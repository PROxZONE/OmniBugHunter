"""Follows values from a request to a dangerous call, through variables, lists, functions and files.

The code is read statement by statement. A variable is "outside" once something from a request (or from an AI
model) was put into it, and stays so until it surely gets another value or passes a cleaning function that fits.
Every function gets a summary: what it returns, and which of its parameters reach a dangerous call. Summaries of
one file, and in a second round those of the whole project, are used wherever the function is called.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from .text import arguments, statements, without_strings

# Where outside values come from, per language.
SOURCES = {
    "python": r"\brequest\.(?:args|form|values|json|data|files|cookies|headers|get_json|get_data|GET|POST|query_params|path_params|body|COOKIES|META|FILES|query|params|query_string)\b|\bself\.(?:get_argument|get_query_argument|get_body_argument)\s*\(|\bevent\[[\"'](?:queryStringParameters|body|pathParameters|headers)",
    "javascript": r"\b(?:req|request|ctx|ctx\.request)\.(?:query|body|params|headers|cookies|param\s*\(|get\s*\(|files?|url|originalUrl|hostname)\b|\bevent\.(?:queryStringParameters|body|pathParameters|headers)\b|\bsearchParams\.get\s*\(",
    "php": r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER\s*\[\s*[\"'](?:HTTP_|QUERY_STRING|REQUEST_URI|PHP_SELF))|\bphp://input|\$request->(?:input|get|query|post|all|cookie|header|json|route)\s*\(|\bInput::(?:get|all)\s*\(",
    "java": r"\b(?:request|req|httpRequest|servletRequest|httpServletRequest|exchange)\.(?:getParameter|getHeader|getQueryString|getCookies|getInputStream|getReader|getPathInfo|getRequestURI|getParameterValues|getParameterMap|getParameterNames|getHeaders|getHeaderNames|getRequestURL|getPart)\s*\(|\bcall\.(?:parameters|receive\w*|request\.\w+)\b",
    "go": r"\b(?:r|req|request)\.(?:URL\.Query\(\)|FormValue\s*\(|PostFormValue\s*\(|Form\b|PostForm\b|Header\.Get\s*\(|Body\b|URL\.(?:Path|RawQuery)|Cookie\s*\(|PathValue\s*\()|\bc\.(?:Query|Param|PostForm|DefaultQuery|GetHeader|Params|FormValue|QueryParam|Cookie)\s*\(|\bmux\.Vars\s*\(|\bchi\.URLParam\s*\(",
    "ruby": r"\bparams\b\s*(?:\[|\.(?:fetch|require|permit|to_unsafe_h))|\brequest\.(?:params|headers|body|query_string|env|GET|POST|cookies)\b|\bcookies\s*\[",
    "csharp": r"\bRequest\.(?:Query|Form|Headers|Cookies|Params|QueryString|Body|Path|InputStream|RawUrl)\b|\bRequest\s*\[|\bHttpContext\.(?:Current\.)?Request\b",
}
# Answers of language models are outside text as well: whoever wrote the prompt or a document steers them.
MODEL = r"\.choices\s*\[\s*0\s*\]\s*\.?\s*(?:message|text|\[)|\.output_text\b|\b(?:completion|response|message|msg|reply)\.content\s*\[\s*0\s*\]\s*\.text|\b(?:llm|chain|agent|model)\.(?:invoke|predict|run|generate|generate_content)\s*\("

# Calls whose result is harmless, whatever goes in. The text of the call is removed before looking for outside values.
_CLEAN_ALL = r"(?<![\w.])(?:int|float|bool|len|count|strlen|parseInt|parseFloat|Number|intval|floatval|isinstance|in_array|ObjectId|sizeof|ord|hash|readFileSync|readFile)\s*(?=\()|\bfs\w*(?:\.promises)?\.(?:readFile|readFileSync|stat|readdir)\s*(?=\()|\bfile_get_contents\s*(?=\((?!\s*[\"']php:))|\bFile\.ReadAll\w+\s*(?=\()|\b(?:os|ioutil)\.ReadFile\s*(?=\()|\b(?:Integer|Long|Double|Boolean|UUID|Guid|int|long|strconv|uuid|hashlib|Math|decimal)\.(?!toString)\w+\s*(?=\()|\.(?:length|size|indexOf|equals|isEmpty|startsWith|endsWith|contains|hasMoreElements|count|index|find|to_i|to_f|startswith|endswith|isdigit|isalnum|Length|Count)\s*(?=\()|\bctype_\w+\s*(?=\()"
_CLEAN_WORDS = r"[\w$.]+\.(?:length|to_i|to_f|size|Length|Count)\b(?!\s*\()|\((?:int|float|bool|long|double)\)\s*\$?[\w$.]+(?:\[[^\]]*\])*"


@dataclass(frozen=True)
class Sink:
    kind: str
    pattern: str  # ends right before the "(" of the call, or is a complete match when ``inline``
    argument: int | None = 0  # which argument is dangerous, None = any
    clean: str = ""
    must: str = ""  # the whole statement has to contain this
    unless: str = ""  # ... and must not contain this
    inline: bool = False
    joined: bool = False  # only when the value is glued into a text, not when it is the whole argument


KINDS: dict[str, tuple[str, str, str, str, str]] = {
    # kind: (title, bug class, severity, CWE, fix)
    "sql": ("SQL injection: outside text becomes part of a database query", "injection.sql", "critical", "CWE-89", "Use parameters (placeholders) for every value and fixed lists for column names."),
    "command": ("Command injection: outside text reaches a shell", "injection.command", "critical", "CWE-78", "Call the program with a list of arguments and without a shell, and check values against a fixed list."),
    "code": ("Code injection: outside text is run as program code", "injection.code", "critical", "CWE-94", "Do not run text as code. Use a fixed table of allowed actions."),
    "template": ("Template injection: outside text is used as a template", "injection.ssti", "critical", "CWE-1336", "Keep templates in files and pass outside values as variables."),
    "deserialize": ("Unsafe deserialization of outside data", "deserialization.untrusted_data", "critical", "CWE-502", "Use a data-only format such as JSON, or sign the data and check the signature first."),
    "path": ("Path traversal: outside text chooses a file", "injection.path_traversal", "high", "CWE-22", "Use an id instead of a file name, or resolve the path and check that it is still inside the intended folder."),
    "ssrf": ("Server-side request forgery: outside text chooses the address the server calls", "ssrf.server_side_request", "high", "CWE-918", "Allow only listed hosts, and refuse private and link-local addresses after resolving the name."),
    "xss": ("Cross-site scripting: outside text is written into a page without encoding", "injection.reflected_xss", "high", "CWE-79", "Encode the value for HTML, or let the template engine do it."),
    "redirect": ("Open redirect: outside text chooses where visitors are sent", "redirect.open", "medium", "CWE-601", "Redirect only to paths of the own site or to a fixed list."),
    "nosql": ("NoSQL injection: outside data is used as a query object", "injection.nosql", "high", "CWE-943", "Turn values into text first (String(x)), or check the request with a schema."),
    "ldap": ("LDAP injection: outside text becomes part of a directory search", "injection.ldap", "high", "CWE-90", "Escape the value with the LDAP library's filter function."),
    "xpath": ("XPath injection: outside text becomes part of an XPath query", "injection.xpath", "high", "CWE-643", "Use XPath variables."),
    "header": ("Header injection: outside text is written into an answer header", "injection.crlf", "medium", "CWE-113", "Remove line breaks, or use a framework function that refuses them."),
    "xxe": ("Outside XML is parsed with external entities", "injection.xxe", "high", "CWE-611", "Turn off document types and external entities in the parser."),
    "regex": ("Outside text is used as a regular expression", "dos.regex", "medium", "CWE-1333", "Escape the text before using it in a pattern, or use a plain text search."),
    "mass": ("Mass assignment: all fields of a request are written to a record", "access_control.mass_assignment", "high", "CWE-915", "Copy only the fields a user may change."),
    "pollution": ("Prototype pollution: a request is merged into an object", "injection.prototype_pollution", "high", "CWE-1321", "Refuse the keys __proto__, constructor and prototype, or copy only known fields."),
    "session": ("Outside value is stored in the login session without a check", "session.trust_boundary", "low", "CWE-501", "Check the value first, and never let visitors choose the name of a session entry."),
    "dos": ("Outside number decides how much memory or time is used", "dos.resource", "medium", "CWE-770", "Set an upper limit."),
}

_PATH_CLEAN = r"basename\s*\(|secure_filename\s*\(|safe_join\s*\(|filepath\.Base\s*\(|GetFileName\s*\(|File\.basename|realpath\s*\(|getName\s*\(\)|\.relative_to\s*\("
_HTML_CLEAN = r"(?<!un)(?<!Un)[eE]scape\w*\s*\(|htmlspecialchars|htmlentities|strip_tags|sanitize|DOMPurify|encodeFor\w+|HtmlEncode|encodeURIComponent|h\s*\(|jsonify|json\.dumps|json_encode|JSON\.stringify|bleach|esc_\w+|EscapeString"
_SHELL_CLEAN = r"shlex\.quote|escapeshellarg|escapeshellcmd|Shellwords|shellescape"
_SQL_CLEAN = r"mysqli?_real_escape_string|->quote\s*\(|\.escape\s*\(|\bescape\s*\(|sanitize_sql|esc_sql|\$wpdb->prepare"

_CLEANERS = {"path": _PATH_CLEAN, "xss": _HTML_CLEAN, "command": _SHELL_CLEAN, "sql": _SQL_CLEAN, "ldap": r"escape_filter_chars|ldap_escape|encodeForLDAP|LdapEncoder", "regex": r"re\.escape|Pattern\.quote|preg_quote", "redirect": r"url_for\s*\(|reverse\s*\("}

SINKS: dict[str, tuple[Sink, ...]] = {
    "python": (
        Sink("sql", r"\.(?:execute|executemany|executescript|raw|mogrify|read_sql\w*)\s*(?=\()", 0, _SQL_CLEAN), Sink("sql", r"\btext\s*(?=\()", 0, must=r"execute|SELECT|INSERT|UPDATE|DELETE", joined=True),
        Sink("command", r"\bos\.(?:system|popen)\s*(?=\()", 0, _SHELL_CLEAN), Sink("command", r"\bsubprocess\.\w+\s*(?=\()", 0, _SHELL_CLEAN, must=r"shell\s*=\s*True|[\"'](?:sh|bash|/bin/sh|cmd)[\"']"), Sink("command", r"\b(?:commands\.getoutput|asyncio\.create_subprocess_shell|pty\.spawn)\s*(?=\()", 0, _SHELL_CLEAN),
        Sink("code", r"(?<![\w.])(?:eval|exec|compile)\s*(?=\()", 0), Sink("template", r"\brender_template_string\s*(?=\()", 0), Sink("template", r"\b(?:jinja2\.)?Template\s*(?=\()|\.from_string\s*(?=\()", 0),
        Sink("deserialize", r"\b(?:c?[pP]ickle|dill|cloudpickle|marshal|shelve|jsonpickle)\.(?:loads?|open|decode)\s*(?=\()", 0), Sink("deserialize", r"\byaml\.(?:load|unsafe_load|full_load)\s*(?=\()", 0, unless=r"SafeLoader|safe_load"),
        Sink("path", r"(?<![\w.])open\s*(?=\()|\b(?:codecs|io|aiofiles)\.open\s*(?=\()|\b(?:pathlib\.)?Path\s*(?=\()|\b(?:send_file|FileResponse|os\.(?:remove|unlink|listdir|rename)|shutil\.\w+|Path)\s*(?=\()", 0, _PATH_CLEAN), Sink("path", r"\b\w+(?=\.(?:read_text|read_bytes|write_text|write_bytes|unlink|iterdir|open)\s*\()", None, _PATH_CLEAN, must=r"\bPath\b", inline=True), Sink("ssrf", r"\b(?:requests|httpx|session|aiohttp)\.(?:get|post|put|head|delete|patch|request)\s*(?=\()|\burlopen\s*(?=\()|\burllib\.request\.Request\s*(?=\()", None),
        Sink("redirect", r"(?<![\w.])(?:flask\.)?(?:redirect|HttpResponseRedirect|RedirectResponse)\s*(?=\()", 0, r"url_for|reverse\s*\(|url_has_allowed_host"), Sink("xss", r"\b(?:HttpResponse|HTMLResponse|Markup|mark_safe|make_response)\s*(?=\()", 0, _HTML_CLEAN, joined=True), Sink("xss", r"^\s*return\s+[rbf]*[\"'][^\"']*<\w[^\n]*$", None, _HTML_CLEAN, inline=True),
        Sink("ldap", r"\.search(?:_s|_ext|_st)?\s*(?=\()", None, r"escape_filter_chars", must=r"ldap|\(\w+=|SCOPE_"), Sink("xpath", r"\.xpath\s*(?=\()|\b(?:etree\.)?XPath\s*(?=\()", 0, r"replace\s*\(\s*[\"'\\]+[\"']", joined=True), Sink("xpath", r"\belementpath\.\w+\s*(?=\()", 1, joined=True), Sink("session", r"\bsession\[(?:[^\[\]]|\[[^\]]*\])+\]\s*=(?!=)[^\n]*", None, inline=True), Sink("xxe", r"\b(?:etree|lxml\.etree)\.(?:fromstring|parse|XML)\s*(?=\()", 0, unless=r"resolve_entities\s*=\s*False|defused"),
        Sink("regex", r"\bre\.(?:compile|match|search|findall|sub|fullmatch)\s*(?=\()", 0, r"re\.escape"), Sink("mass", r"\b[A-Z]\w+(?:\.objects\.(?:create|update_or_create)|\.query\.\w+)?\s*(?=\(\s*\*\*)", 0),
    ),
    "javascript": (
        Sink("sql", r"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|whereRaw|orderByRaw|selectRaw|havingRaw|all|run|exec|each|prepare)\s*(?=\()", 0, _SQL_CLEAN, must=r"(?i)\b(?:select\s|insert\s+into|update\s+\w+\s+set|delete\s+from|where\s|order\s+by)|sql", joined=True), Sink("sql", r"\.(?:\$queryRawUnsafe|\$executeRawUnsafe|query)\s*(?=\(\s*(?:sql|query|q|statement|stmt)\s*[,)])", 0, _SQL_CLEAN),
        Sink("command", r"(?<![\w.$])(?:exec|execSync)\s*(?=\()|\b(?:child_process|cp|childProcess|shell)\.(?:exec|execSync)\s*(?=\()", 0, _SHELL_CLEAN), Sink("command", r"\b(?:spawn|spawnSync|execFile)\s*(?=\()", None, must=r"shell\s*:\s*true|[\"'](?:sh|bash|/bin/sh|cmd)[\"']"),
        Sink("code", r"(?<![\w.$])eval\s*(?=\()|\bnew\s+Function\s*(?=\()|\bvm\.(?:runIn\w+|Script)\s*(?=\()|\bset(?:Timeout|Interval)\s*(?=\(\s*[`\"'])", 0), Sink("template", r"\b(?:ejs|pug|jade|handlebars|Handlebars|nunjucks|mustache|doT|swig|_)\.(?:render|compile|renderString|template)\s*(?=\()", 0),
        Sink("deserialize", r"\b(?:serialize|nodeSerialize|serializer)\.unserialize\s*(?=\()|(?<![\w.])unserialize\s*(?=\()", 0), Sink("deserialize", r"\byaml\.load\s*(?=\()", 0, must=r"DEFAULT_FULL_SCHEMA|js-yaml-js-types"), Sink("path", r"\bfs(?:\.promises|Promises)?\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|readdir|createWriteStream|rm|stat)\s*(?=\()|\bres\.(?:sendFile|download)\s*(?=\()|(?<![\w.])(?:readFile|createReadStream|sendFile)\s*(?=\()", 0, _PATH_CLEAN + r"|path\.basename"),
        Sink("ssrf", r"\b(?:axios(?:\.\w+)?|got(?:\.\w+)?|superagent\.\w+|needle\.\w+|https?\.(?:get|request)|undici\.\w+)\s*(?=\()|(?<![\w.$])(?:fetch|nodeFetch|request)\s*(?=\()", 0), Sink("redirect", r"\b(?:res|reply|response|ctx)\.redirect\s*(?=\()", None),
        Sink("xss", r"\b(?:res|response|reply)\.(?:send|write|end)\s*(?=\()", 0, _HTML_CLEAN, must=r"<\w", joined=True), Sink("nosql", r"\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\s*(?=\()", None, r"String\s*\(|\.toString\s*\(|sanitize|\$eq|escape", must=r"\{|req\.body\s*\)|req\.query\s*\)", unless=r"\bwhere\s*:|\.find\w*\s*\(\s*\(?[^)]*\)?\s*=>"),
        Sink("regex", r"\bnew\s+RegExp\s*(?=\()", 0, r"escape\w*\s*\("), Sink("mass", r"\b[A-Z]\w+\.(?:create|insertMany|update|findByIdAndUpdate|build)\s*(?=\()|\bnew\s+[A-Z]\w*(?:User|Account|Profile|Order|Customer|Member|Admin)\w*\s*(?=\()|\bnew\s+(?:User|Account|Profile|Order|Customer|Member)\s*(?=\()|\bObject\.assign\s*(?=\(\s*(?:user|account|profile|order|member|customer|existing|record|doc)\b)", None, r"pick\s*\(|validated|whitelist", must=r"(?:req|request|ctx\.request)\.body\s*[,)}]"),
        Sink("pollution", r"(?<![\w$])(?:_|lodash)\.(?:merge|mergeWith|defaultsDeep|set|setWith)\s*(?=\()|\$\.extend\s*(?=\(\s*true)|\b(?:deepmerge|deepMerge|mergeDeep|merge|extend)\s*(?=\()", None), Sink("header", r"\b(?:res|response)\.(?:writeHead)\s*(?=\()", None, must=r"\\r\\n"),
        Sink("dos", r"\b(?:Buffer\.alloc(?:Unsafe)?|new\s+Array)\s*(?=\()|\.repeat\s*(?=\()", 0, r"Math\.min"),
    ),
    "php": (
        Sink("sql", r"\b(?:mysqli_query|mysqli_multi_query|pg_query|sqlsrv_query|oci_parse|mysqli_prepare)\s*(?=\()", 1, _SQL_CLEAN), Sink("sql", r"\b(?:mysql_query|mssql_query|sqlite_query)\s*(?=\()|->(?:query|exec|prepare|multi_query|get_results|get_row|get_var|whereRaw|orderByRaw|selectRaw|havingRaw|statement)\s*(?=\()|\bDB::(?:raw|select|statement|unprepared|insert|update|delete)\s*(?=\()", 0, _SQL_CLEAN),
        Sink("command", r"(?<![\w>:$])(?:exec|system|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*(?=\()", 0, _SHELL_CLEAN), Sink("command", r"`[^`]*\$[^`]*`", None, _SHELL_CLEAN, inline=True), Sink("code", r"(?<![\w>:$])(?:eval|assert|create_function)\s*(?=\()|\bpreg_replace\s*(?=\(\s*[\"']/[^\"']*/\w*e)", None),
        Sink("deserialize", r"(?<![\w>:$])unserialize\s*(?=\()", 0, unless=r"allowed_classes"), Sink("path", r"\b(?:include|require|include_once|require_once)\b\s*\(?[^;]*", None, _PATH_CLEAN, inline=True), Sink("path", r"(?<![\w>:$])(?:file_get_contents|readfile|fopen|file|unlink|file_put_contents|copy|show_source|highlight_file|move_uploaded_file)\s*(?=\()", None, _PATH_CLEAN, unless=r"php://input"),
        Sink("ssrf", r"\bcurl_init\s*(?=\()", 0), Sink("ssrf", r"\bcurl_setopt\s*(?=\([^,]+,\s*CURLOPT_URL)", 2), Sink("redirect", r"\bheader\s*(?=\(\s*[\"'][Ll]ocation:)", 0), Sink("header", r"\bheader\s*(?=\((?!\s*[\"'][Ll]ocation:))", 0),
        Sink("xss", r"(?:^|[;{}?]\s*|<\?(?:php|=)\s*)(?:echo|print)\b[^;]*|<\?=[^;?]*", None, _HTML_CLEAN, inline=True), Sink("template", r"->(?:createTemplate|renderString|fromString)\s*(?=\()", 0), Sink("ldap", r"\bldap_(?:search|list|read)\s*(?=\()", 2, r"ldap_escape"), Sink("xpath", r"->(?:xpath|evaluate)\s*(?=\()", 0, joined=True),
        Sink("mass", r"\b[A-Z]\w+::(?:create|insert|forceCreate|updateOrCreate)\s*(?=\()|->(?:update|fill|forceFill)\s*(?=\()", None, r"validated|only\s*\(", must=r"->all\s*\(\)|\$_POST\s*[),]"), Sink("xxe", r"\b(?:simplexml_load_string|simplexml_load_file)\s*(?=\()|->loadXML\s*(?=\()", None, must=r"LIBXML_NOENT|LIBXML_DTDLOAD"),
    ),
    "java": (
        Sink("sql", r"\.(?:executeQuery|executeUpdate|execute|addBatch|prepareStatement|prepareCall|createQuery|createNativeQuery|createSQLQuery|queryForObject|queryForList|queryForMap|rawQuery|execSQL|queryForRowSet)\s*(?=\()|\b(?:\w+\.)*(?i:jdbctemplate)\.\w+\s*(?=\()", 0, _SQL_CLEAN),
        Sink("command", r"\.(?:exec|command)\s*(?=\()|\bnew\s+(?:[\w.]+\.)?ProcessBuilder\s*(?=\()", None, must=r"Runtime|getRuntime|ProcessBuilder|runtime"), Sink("code", r"\b(?:engine|scriptEngine|nashorn)\.eval\s*(?=\()|\.parseExpression\s*(?=\()|\bOgnl\.\w+\s*(?=\()|\bnew\s+GroovyShell\s*\(\)\.evaluate\s*(?=\()|\.createValueExpression\s*(?=\()", None),
        Sink("deserialize", r"\bnew\s+(?:[a-z]\w*\.)*(?:ObjectInputStream|XMLDecoder)\s*(?=\()|\.fromXML\s*(?=\()", 0, unless=r"ValidatingObjectInputStream"), Sink("path", r"\bnew\s+(?:[a-z]\w*\.)*(?:File|FileInputStream|FileReader|FileOutputStream|RandomAccessFile|FileWriter)\s*(?=\()|\b(?:Paths\.get|Path\.of|Files\.\w+)\s*(?=\()|\.resolve\s*(?=\()", None, _PATH_CLEAN + r"|FilenameUtils"),
        Sink("ssrf", r"\bnew\s+(?:[a-z]\w*\.)*(?:URL|HttpGet|HttpPost)\s*(?=\()|\bURI\.create\s*(?=\()|\brestTemplate\.\w+\s*(?=\()|\bwebClient\.\w+\s*(?=\()", 0), Sink("redirect", r"\.sendRedirect\s*(?=\()|\bnew\s+RedirectView\s*(?=\()", 0), Sink("redirect", r"return\s+\"redirect:\"\s*\+[^;]*", None, inline=True),
        Sink("xss", r"\b(?:out|writer|pw|printWriter|(?:\w+\.)?getWriter\(\)|(?:\w+\.)?getOutputStream\(\))\.(?:print|println|write|printf|append|format)\s*(?=\()", None, _HTML_CLEAN), Sink("template", r"\bnew\s+Template\s*(?=\()|\bVelocity\.evaluate\s*(?=\()|\.process\s*(?=\(\s*\"\"\s*\+)", None),
        Sink("ldap", r"\.search\s*(?=\()", 1, r"encodeForLDAP|LdapEncoder", must=r"\(\w+=|ctx|dirContext|ldap"), Sink("xpath", r"\.(?:evaluate|compile)\s*(?=\()", 0, r"replace(?:All)?\s*\(\s*[\"'\\]+[\"']", must=r"(?i)xpath"), Sink("header", r"\.(?:setHeader|addHeader)\s*(?=\()", 1, r"replaceAll|encode"), Sink("session", r"\.getSession\s*\([^)]*\)\.(?:setAttribute|putValue)\s*(?=\()", None),
        Sink("regex", r"\bPattern\.compile\s*(?=\()", 0, r"Pattern\.quote"),
    ),
    "go": (
        Sink("sql", r"\.(?:Query|QueryRow|Exec|Prepare|Raw)\s*(?=\()", 0), Sink("sql", r"\.(?:QueryContext|QueryRowContext|ExecContext|PrepareContext)\s*(?=\()", 1), Sink("sql", r"\.(?:Where|Order|Having|Select|Joins)\s*(?=\()", 0, joined=True), Sink("command", r"\bexec\.Command(?:Context)?\s*(?=\()", None, must=r"[\"'](?:sh|bash|/bin/sh|/bin/bash|cmd)[\"']"),
        Sink("path", r"\b(?:os\.(?:Open|OpenFile|ReadFile|Remove|Create|WriteFile)|ioutil\.(?:ReadFile|WriteFile)|http\.ServeFile)\s*(?=\()", None, _PATH_CLEAN + r"|filepath\.IsLocal|os\.OpenRoot"), Sink("ssrf", r"\bhttp\.(?:Get|Post|PostForm|Head)\s*(?=\()", 0), Sink("ssrf", r"\bhttp\.NewRequest\s*(?=\()", 1), Sink("ssrf", r"\bhttp\.NewRequestWithContext\s*(?=\()", 2),
        Sink("redirect", r"\bhttp\.Redirect\s*(?=\()", 2), Sink("redirect", r"\bc\.Redirect\s*(?=\()", 1), Sink("xss", r"\bfmt\.Fprint(?:f|ln)?\s*(?=\(\s*w\b)|\bw\.Write\s*(?=\()|\bio\.WriteString\s*(?=\(\s*w\b)", None, _HTML_CLEAN + r"|application/json|text/plain"), Sink("xss", r"\btemplate\.(?:HTML|JS|URL)\s*(?=\()", 0, _HTML_CLEAN),
        Sink("template", r"template\.New\([^)]*\)\.Parse\s*(?=\()", 0), Sink("dos", r"\bmake\s*(?=\(\s*\[\])", 1), Sink("regex", r"(?!x)x", 0),
    ),
    "ruby": (
        Sink("sql", r"\.(?:where|find_by_sql|order|group|having|joins|select|pluck|exists\?|delete_all|update_all|execute|exec_query|from)\s*(?=\()", 0, _SQL_CLEAN, joined=True), Sink("sql", r"\.(?:where|order|find_by_sql)\s+\"[^\"]*#\{[^\n]*", None, _SQL_CLEAN, inline=True), Sink("command", r"(?<![\w.])(?:system|exec|spawn|IO\.popen|Open3\.\w+)\s*(?=\()", 0, _SHELL_CLEAN, joined=True), Sink("command", r"(?<![\w.])(?:system|exec)\s+\"[^\"]*#\{[^\n]*|`[^`]*#\{[^`]*`|%x[({][^)}]*#\{[^\n]*", None, _SHELL_CLEAN, inline=True),
        Sink("code", r"(?<![\w.])eval\s*(?=\()|\.(?:instance_eval|class_eval|constantize|public_send|send)\s*(?=\()", 0), Sink("code", r"\bparams\[[^\]]+\]\.constantize", None, inline=True), Sink("deserialize", r"\b(?:Marshal|YAML|Oj)\.(?:load|unsafe_load|restore)\s*(?=\()", 0, unless=r"safe"), Sink("path", r"\b(?:File\.(?:read|open|new|delete|readlines)|IO\.read|send_file|FileUtils\.\w+)\s*(?=\()|\bsend_file\s+[^\n]*", None, _PATH_CLEAN),
        Sink("ssrf", r"\b(?:Net::HTTP\.\w+|HTTParty\.\w+|RestClient\.\w+|Faraday\.\w+|URI\.open|open-uri|URI\.parse)\s*(?=\()", 0), Sink("redirect", r"\bredirect_to\s*\(?[^\n]*", None, r"_path|_url|only_path", inline=True), Sink("xss", r"\.html_safe\b|\braw\s*\(?[^\n]*|<%==[^\n]*", None, _HTML_CLEAN, inline=True), Sink("template", r"\bERB\.new\s*(?=\()|\brender\s+inline:[^\n]*", None), Sink("mass", r"\.(?:new|create|update|update_attributes|assign_attributes)!?\s*(?=\()", 0, r"permit\s*\(", must=r"params\[:\w+\]\s*\)|params\s*\)|permit!"),
        Sink("regex", r"\bRegexp\.new\s*(?=\()", 0, r"Regexp\.escape"),
    ),
    "csharp": (
        Sink("sql", r"\bnew\s+(?:Sql|OleDb|Odbc|MySql|Npgsql|Sqlite|SQLite|Oracle)Command\s*(?=\()|\.(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlCommand|SqlQuery|Query|QueryAsync|ExecuteAsync)\s*(?=\()", 0), Sink("sql", r"\.CommandText\s*=(?!=)[^;]*", None, inline=True), Sink("command", r"\bProcess\.Start\s*(?=\()", None), Sink("command", r"\.Arguments\s*=(?!=)[^;]*", None, inline=True),
        Sink("path", r"\b(?:System\.IO\.)?File\.(?:ReadAllText|ReadAllBytes|Open|OpenRead|WriteAllText|Delete|ReadAllLines)\s*(?=\()|\bnew\s+(?:FileStream|StreamReader)\s*(?=\()|\bPhysicalFile\s*(?=\()", 0, _PATH_CLEAN), Sink("ssrf", r"\.(?:GetAsync|PostAsync|GetStringAsync|DownloadString|GetStreamAsync)\s*(?=\()|\bWebRequest\.Create\s*(?=\()", 0),
        Sink("redirect", r"(?<![\w.])(?:Redirect|RedirectPermanent)\s*(?=\()|\bResponse\.Redirect\s*(?=\()", 0, r"IsLocalUrl|LocalRedirect"), Sink("xss", r"\b(?:Html\.Raw|Response\.Write|new\s+HtmlString)\s*(?=\()", 0, _HTML_CLEAN), Sink("deserialize", r"\b(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|SoapFormatter|ObjectStateFormatter)\b[^;]*Deserialize\s*(?=\()|\bformatter\.Deserialize\s*(?=\()", None), Sink("ldap", r"\.Filter\s*=(?!=)[^;]*", None, inline=True), Sink("xpath", r"\.(?:SelectNodes|SelectSingleNode|XPathSelectElement)\s*(?=\()", 0, joined=True),
    ),
}

_FUNCTION = {
    "python": r"^\s*(?:async\s+)?def\s+(\w+)\s*\((.*)\)\s*(?:->[^:]+)?:", "php": r"\bfunction\s+(\w+)\s*\(([^)]*)\)", "go": r"^\s*func\s+(?:\([^)]*\)\s*)?(\w+)\s*(?:\[[^\]]*\])?\(((?:[^()]|\([^()]*\))*)\)", "ruby": r"^\s*def\s+(?:self\.)?([\w?!]+)\s*(?:\((.*)\))?",
    "java": r"^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:(?:public|private|protected|static|final|override|suspend|synchronized|open|internal)\s+)+(?:fun\s+)?(?:<[^>]*>\s*)?(?:[\w<>\[\],.?]+\s+)?(\w+)\s*\((.*)\)\s*(?:throws [\w, .]+)?(?::\s*[\w<>?]+\s*)?\{?\s*$|^\s*fun\s+(\w+)\s*\((.*)\)",
    "csharp": r"^\s*(?:\[[^\]]*\]\s*)*(?:(?:public|private|protected|internal|static|async|override|virtual|sealed)\s+)+(?:[\w<>\[\],.?]+\s+)?(\w+)\s*\((.*)\)\s*\{?\s*$",
    "javascript": r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*\(((?:[^()]|\([^()]*\))*)\)|^\s*(?:export\s+)?(?:(?:const|let|var)\s+|(?:[\w$]+\.)+)([\w$]+)\s*=\s*(?:async\s*)?(?:function\s*\w*\s*)?\(((?:[^()]|\([^()]*\))*)\)\s*(?::[^={]+)?(?:=>|\{)|^\s*(?:(?:async|static|public|private|protected|override)\s+)*([\w$]+)\s*\(((?:[^()]|\([^()]*\))*)\)\s*(?::\s*[^={]+)?\{\s*$",
}
_ROUTE = {
    "python": r"^\s*@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete)\s*\(", "java": r"@(?:\w*Mapping|Path|GET|POST|PUT|DELETE)\b", "csharp": r"\[(?:Http\w+|Route)\b",
}
_ASSIGN = {
    "php": r"^\s*\$(\w+)((?:\[[^\]]*\])*)\s*(\.|\?\?|\+)?=(?!=|>)(.*)$", "python": r"^\s*(?:(?:if|while|elif)\s*\(?\s*(?=\w+\s*:=))?((?:\w+)(?:\s*,\s*\w+)*)((?:\[[^\]]*\])*)\s*(?::\s*[\w\[\], .|]+)?\s*(:|\+)?=(?!=)(.*)$",
    "ruby": r"^\s*@?(\w+)((?:\[[^\]]*\])*)\s*(\|\||\+)?=(?![=~>])(.*)$", "go": r"^\s*(?:(?:if|switch)\s+)?(?:var\s+)?(\w+(?:\s*,\s*\w+)*)((?:\[[^\]]*\])*)\s*(?:[\w.\[\]*]+\s*)?(:|\+)?=(?!=)(.*)$",
    "java": r"^\s*(?:final\s+)?(?:(?:val|var)\s+)?(?:[\w<>\[\],.?]+(?:\s*<[^=;]*>)?(?:\[\])*\s+)?(\w+)((?:\[[^\]]*\])*)\s*(?::\s*[\w<>?]+\s*)?(\+)?=(?!=)(.*)$", "csharp": r"^\s*(?:[\w<>\[\],.?]+\s+)?(\w+)((?:\[[^\]]*\])*)\s*(\+)?=(?![=>])(.*)$",
    "javascript": r"^\s*(?:export\s+)?(?:(?:const|let|var)\s+)?([\w$]+|\{[^}]*\}|\[[^\]]*\])((?:\[[^\]]*\])*)\s*(?::\s*[\w<>\[\]|. ]+)?\s*(\+)?=(?![=>])(.*)$",
}
_NUMBER = r"^\s*(?:final\s+|const\s+)?(?:int|long|short|byte|boolean|bool|float|double|decimal|Integer|Long|Guid|UUID)\s+\w+\s*="
_PLAIN = r"\s*(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|-?\d+)\s*"
_NOT_A_FUNCTION = {"if", "for", "while", "switch", "catch", "return", "function", "else", "do", "try", "with", "constructor"}
_COMMON = {"verify", "check", "validate", "decode", "encode", "sign", "log", "error", "emit", "handle", "process", "value", "exec", "then", "catch", "map", "remove", "insert", "push", "print", "write", "convert", "apply", "constructor", "get", "set", "add", "put", "open", "read", "write", "close", "next", "find", "main", "init", "call", "apply", "send", "load", "save", "parse", "format", "replace", "append", "toString", "equals", "query", "execute", "update", "create", "delete", "run", "start", "test", "render", "filter", "join", "split", "copy"}


@dataclass(frozen=True)
class Origin:
    """Where a value comes from: a request (``outside``), an AI model, or parameters of the function being read."""

    outside: str = ""
    model: bool = False
    params: frozenset[int] = frozenset()
    text: bool = False  # it was glued into a longer text
    clean: frozenset[str] = frozenset()  # kinds of dangerous calls it was cleaned for

    def __bool__(self) -> bool:
        return bool(self.outside or self.params)

    def __or__(self, other: "Origin") -> "Origin":
        first = self if self.outside else other
        clean = self.clean & other.clean if self and other else self.clean | other.clean
        return Origin(first.outside, first.model, self.params | other.params, self.text or other.text, clean)


NOTHING = Origin()


@dataclass(frozen=True)
class Summary:
    source: str = ""  # returns outside data on its own
    passes: frozenset[int] = frozenset()  # parameters that come back in the result
    sinks: frozenset[tuple[int, str]] = frozenset()  # (parameter, kind of dangerous call it reaches)
    clean: frozenset[str] = frozenset()  # the result is cleaned for these kinds


@dataclass(frozen=True)
class Flow:
    line: int
    kind: str
    source: str
    text: str
    model: bool = False
    through: str = ""  # function that contains the dangerous call


Known = dict[tuple[str, int], Summary]


@dataclass
class _Function:
    name: str
    parameters: list[str]
    typed: str
    routed: bool
    body: list[tuple[int, str]] = field(default_factory=list)


def _names(target: str) -> list[str]:
    if target[:1] in "{[":
        return [n for part in target[1:-1].split(",") for n in [re.split(r"[:=]", part)[-1 if ":" in part and "=" not in part else 0].strip(" .")] if re.fullmatch(r"[\w$]+", n)]
    return [n.strip() for n in target.split(",") if n.strip() not in ("_", "err", "ok", "error")]


def _parameters(text: str, language: str) -> list[str]:
    """Names of the parameters in order."""
    parts, depth, last = [], 0, ""
    for char in text:
        depth += (char in "([{<") - (char in ")]}>")
        if char == "," and depth == 0:
            parts.append(last)
            last = ""
        else:
            last += char
    parts.append(last)
    out = []
    for part in parts:
        part = part.split("=")[0].strip()
        if not part:
            continue
        if language in ("java", "csharp") and not re.search(r"\w\s*:", part):
            found = re.search(r"(\w+)\s*(?:\[\])?$", part)
        elif language == "php":
            found = re.search(r"\$(\w+)", part)
        else:
            found = re.match(r"[*&.]*([\w$]+)", part)
        out.append(found.group(1) if found else "")
    return out[1:] if language == "python" and out[:1] in (["self"], ["cls"]) else out


def _code_parts(text: str, language: str) -> str:
    """The text without quoted parts, but with the variables inside f"...{x}", `...${x}`, "...#{x}" and "...$x"."""
    pieces: list[str] = []

    def keep(match: re.Match[str]) -> str:
        quoted = match.group()
        before = text[max(0, match.start() - 2) : match.start()]
        if language == "python" and re.search(r"[fF][rR]?$|[rR][fF]$", before):
            pieces.extend(re.findall(r"\{([^{}]+)\}", quoted))
        elif language in ("javascript", "java") and (quoted[0] == "`" or language == "java"):
            pieces.extend(re.findall(r"\$\{([^{}]+)\}", quoted) + (re.findall(r"\$(\w+)", quoted) if language == "java" else []))
        elif language == "ruby" and quoted[0] in "\"`":
            pieces.extend(re.findall(r"#\{([^{}]+)\}", quoted))
        elif language == "csharp" and "$" in before:
            pieces.extend(re.findall(r"\{([^{}:]+)", quoted))
        elif language == "php" and quoted[0] in "\"`":
            pieces.extend(re.findall(r"\$\{?\w+", quoted))
        return quoted[0] * 2

    bare = re.sub(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`", keep, text)
    return " ; ".join([bare, *pieces])


def _glued(text: str) -> bool:
    """Whether the expression builds a text out of several pieces."""
    return bool(re.search(r"\+|\.format\s*\(|%\s*[\w(]|\$\{|#\{|\bf[\"']|String\.format|fmt\.Sprintf|\.concat\s*\(|\$\"|\"\s*\.\s*\$|\"[^\"]*\$\w+", text))


def _without_calls(text: str, pattern: str) -> str:
    """The text without calls of the given functions, together with what stands before the dot and in the brackets."""
    for _ in range(20):
        match = re.search(pattern, text)
        if not match:
            break
        opening = text.find("(", match.end() - 1)
        if opening < 0:
            break
        end = _closing(text, opening)
        start = match.start()
        if text[start] == ".":  # x.y.length() is about x
            before = re.search(r"[\w$.]+$", text[:start])
            start = before.start() if before else start
        text = text[:start] + " 0 " + text[end + 1 :]
    return re.sub(_CLEAN_WORDS, " 0 ", text)


def _closing(text: str, opening: int) -> int:
    depth, quote, i = 0, "", opening
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\":
                i += 1
            elif char == quote:
                quote = ""
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if not depth:
                return i
        i += 1
    return len(text)


def split_functions(text: str, language: str) -> list[_Function]:
    """Every function with its statements. Statements of a function inside another one belong to both."""
    function, route = re.compile(_FUNCTION[language]), re.compile(_ROUTE.get(language, r"(?!x)x"))
    module = _Function("", [], "", False)
    out = [module]
    open_: list[list] = []  # [function, indentation or depth at its start, whether its block has begun]
    routed, depth, by_indent = False, 0, language in ("python", "ruby")
    for number, statement in statements(text, language):
        if len(statement) > 6000:
            continue
        bare = without_strings(statement)
        indent = len(statement) - len(statement.lstrip())
        if by_indent:
            while open_ and indent <= open_[-1][1]:
                open_.pop()
        elif open_ and not open_[-1][2]:
            if "{" in bare and re.match(r"\s*(?:\{|throws\b|where\b|:)", bare):
                open_[-1][2] = True
            elif not re.match(r"\s*(?:throws|where)\b", bare):
                open_.pop()  # a declaration without a body
        if route.search(statement):
            routed = True
        begins = function.search(statement)
        if begins:
            groups = [g for g in begins.groups() if g is not None]
            if groups and groups[0] not in _NOT_A_FUNCTION:
                parameters = groups[1] if len(groups) > 1 else ""
                new = _Function(groups[0], _parameters(parameters, language), parameters, routed)
                out.append(new)
                open_.append([new, indent if by_indent else depth, bare.count("{") > bare.count("}")])
                routed = False
        for entry in open_ or [[module]]:
            entry[0].body.append((number, statement))
        if not by_indent:
            depth += bare.count("{") - bare.count("}")
            while open_ and open_[-1][2] and depth <= open_[-1][1]:
                open_.pop()
    return out


class _Reader:
    """Reads one function from top to bottom."""

    def __init__(self, language: str, function: _Function, known: Known, shared: Known, server: bool, flask: bool) -> None:
        self.language, self.function, self.known, self.shared, self.server, self.flask = language, function, known, shared, server, flask
        self.source, self.model = re.compile(SOURCES[language]), re.compile(MODEL)
        self.tainted: dict[str, Origin] = {}
        self.where: dict[str, tuple[int, ...]] = {}  # block in which the variable became outside
        self.lists: dict[str, list[Origin]] = {}
        self.maps: dict[str, dict[str, Origin]] = {}
        self.made: dict[str, str] = {}  # what a variable was put together from
        self.safe: dict[str, int] = {}  # variable: block in which it was checked
        self.blocks: list[tuple[int, int]] = [(0, 0)]  # (indentation, number)
        self.count = 0
        self.returned = NOTHING
        self.flows: list[Flow] = []
        self.sinks: set[tuple[int, str]] = set()
        for i, name in enumerate(function.parameters):
            if name:
                self._mark(name, Origin(self._parameter(name), False, frozenset({i})))

    def _parameter(self, name: str) -> str:
        """Whether a parameter is filled straight from a request."""
        if self.language == "python":
            typed = re.search(rf"\b{re.escape(name)}\s*:\s*(?:int|float|bool|UUID)\b|\b{re.escape(name)}\s*(?::[^,=]*)?=\s*(?:Depends|Security)\b", self.function.typed)
            return "" if not self.function.routed or typed or name in ("request", "db", "session", "response") else "a route parameter"
        marked = re.search(rf"(?:@(?:RequestParam|PathVariable|RequestBody|RequestHeader|QueryParam|PathParam|CookieValue|FormParam)|\[From\w+\])(?:\([^)]*\))?\s*(?:final\s+)?([\w<>\[\]?]+)\s+{re.escape(name)}\b", self.function.typed)
        return "a request parameter" if marked and marked.group(1) not in ("int", "Integer", "long", "Long", "UUID", "Guid", "boolean", "bool", "double", "float", "Double", "BigDecimal") else ""

    # --- blocks ---

    def _path(self) -> tuple[int, ...]:
        return tuple(n for _, n in self.blocks)

    def _push(self, indent: int) -> None:
        self.count += 1
        self.blocks.append((indent, self.count))

    def _mark(self, name: str, origin: Origin) -> None:
        self.tainted[name] = origin
        self.where[name] = self._path()
        self.safe.pop(name, None)

    def _clear(self, name: str, conditional: bool) -> None:
        """Forget an outside value, but only when this assignment surely runs after the one before."""
        path = self._path()
        if not conditional and self.where.get(name, ())[: len(path)] == path:
            for box in (self.tainted, self.where, self.lists, self.maps):
                box.pop(name, None)

    # --- expressions ---

    def _variable(self, name: str) -> str:
        return rf"\$\{{?{re.escape(name)}(?!\w)" if self.language == "php" else rf"(?<![\w$.]){re.escape(name)}(?![\w$]|\s*=(?!=)|\s*:(?!:))"

    def origin(self, text: str, clean: str = "", depth: int = 0) -> Origin:
        """Where the value of an expression comes from."""
        if not text.strip() or depth > 6:
            return NOTHING
        choice = re.match(r"^(.*?[=<>!]=?.*?)\?(?![.?:>])(.*):(.*)$", text) if self.language != "python" else None
        if choice and "::" not in text:
            text = choice.group(2) + " ; " + choice.group(3)
        elif self.language == "python":
            text = re.sub(r"\bif\b.*?\belse\b", " ; ", text)
        glued = _glued(text)
        if clean:
            text = self._scrub(text, clean)
        text = _without_calls(text, _CLEAN_ALL)
        found = NOTHING
        text, inner = self._calls(text, clean, depth)
        found |= inner
        text, inner = self._elements(text)
        found |= inner
        live = _code_parts(text, self.language)
        direct = self.source.search(live) or (self.source.search(text) if "event[" in text else None)
        if direct:
            found |= Origin(direct.group().strip(" ("))
        elif self.model.search(live):
            found |= Origin("an answer of a language model", True)
        path = self._path()
        for name, origin in self.tainted.items():
            if self.safe.get(name) not in path and re.search(self._variable(name), live):
                found |= origin
        return replace(found, text=True) if found and glued else found

    def _value(self, text: str) -> Origin:
        """Like origin, and remembers what the value was cleaned for."""
        found = self.origin(text)
        if not found:
            return found
        return replace(found, clean=found.clean | {kind for kind, pattern in _CLEANERS.items() if re.search(pattern, text) and not self.origin(text, pattern)})

    @staticmethod
    def _scrub(text: str, clean: str) -> str:
        """Remove what a cleaning function was applied to."""
        for _ in range(20):
            match = re.search(clean, text)
            if not match:
                break
            opening = match.end() - 1 if text[match.end() - 1 : match.end()] == "(" else text.find("(", match.end())
            if opening < 0 or text[match.end() : opening].strip(" \t"):
                return ""  # a word that says the value was handled
            before = re.search(r"[\w$.\[\]\"']+$", text[: match.start()]) if re.match(r"\.|replace|toString", match.group()) else None
            text = text[: before.start() if before else match.start()] + " 0 " + text[_closing(text, opening) + 1 :]
        return text

    def _calls(self, text: str, clean: str, depth: int) -> tuple[str, Origin]:
        """Replace calls of functions with a known summary by their result."""
        found, position = NOTHING, 0
        while True:
            match = re.compile(r"(?<![\w$])([A-Za-z_]\w*)\s*\(").search(text, position)
            if not match:
                return text, found
            every = arguments(text, match.end() - 1)
            summary = self._summary(match.group(1), len(every))
            if summary is None:
                position = match.end()
                continue
            if summary.source:
                found |= Origin(summary.source, clean=summary.clean)
            for i in summary.passes:
                passed = self.origin(every[i], clean, depth + 1) if i < len(every) else NOTHING
                if passed:
                    found |= replace(passed, clean=passed.clean | summary.clean)
            end = _closing(text, match.end() - 1)
            text = text[: match.start()] + " 0 " + text[end + 1 :]
            position = match.start()

    def _summary(self, name: str, count: int) -> Summary | None:
        return self.known.get((name, count)) or (self.shared.get((name, count)) if name not in _COMMON and len(name) > 3 else None)

    def _elements(self, text: str) -> tuple[str, Origin]:
        """Replace x.get("key"), x["key"] and x[0] of containers that were filled in view by what is in there."""
        found = NOTHING
        for name in [*self.lists, *self.maps]:
            for match in reversed(list(re.finditer(rf"(?<![\w$.])\$?{re.escape(name)}(?:\.get\s*\(({_PLAIN}(?:,{_PLAIN})?)\)|\[({_PLAIN})\])", text))):
                key = re.sub(r"\s+", "", match.group(1) or match.group(2))
                if name in self.maps and key in self.maps[name]:
                    found |= self.maps[name][key]
                elif name in self.lists and re.fullmatch(r"-?\d+", key) and -len(self.lists[name]) <= int(key) < len(self.lists[name]):
                    found |= self.lists[name][int(key)]
                else:
                    continue
                text = text[: match.start()] + " 0 " + text[match.end() :]
        return text, found

    # --- statements ---

    def read(self) -> None:
        following = [s for _, s in self.function.body]
        waiting = False  # "if (...)" without brackets: the next statement may not run
        for i, (number, statement) in enumerate(self.function.body):
            bare = re.sub(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", '""', statement)
            if self.language in ("python", "ruby"):
                indent = len(statement) - len(statement.lstrip())
                while len(self.blocks) > 1 and indent < self.blocks[-1][0]:
                    self.blocks.pop()
                if indent > self.blocks[-1][0]:
                    self._push(indent)
            else:
                for _ in range(len(re.match(r"[\s}]*", bare).group().replace(" ", "").replace("\t", ""))):  # type: ignore[union-attr]
                    if len(self.blocks) > 1:
                        self.blocks.pop()
                if re.match(r"\s*(?:case\b.*|default\s*):", bare) and len(self.blocks) > 1:
                    self.blocks.pop()
                    self._push(0)
            checked = self._guard(statement, following, i)
            self._sinks(number, statement)
            conditional = waiting or bool(re.match(r"\s*(?:}\s*)?(?:(?:else\s+)?(?:if|while|for)\b.*\)\s*[^\s{(]|else\s+(?!if\b)[^\s{])", bare)) and self.language not in ("python", "go")
            self._assign(statement, conditional)
            self._fill(statement)
            self._loop(statement)
            if re.match(r"\s*return\b", statement):
                self.returned |= self._value(re.sub(r"^\s*return\b", "", statement))
            waiting = self.language not in ("python", "ruby", "go") and bool(re.match(r"\s*(?:}\s*)?(?:(?:else\s+)?(?:if|for|while)\b.*\)|else)\s*$", bare))
            if self.language not in ("python", "ruby"):
                opened = bare.lstrip(" \t}").count("{") - bare.lstrip(" \t}").count("}")
                for _ in range(opened):
                    self._push(0)
                for _ in range(-opened):
                    if len(self.blocks) > 1:
                        self.blocks.pop()
            if checked:
                for name in checked:
                    self.safe[name] = self.count if self.language not in ("python", "ruby") else self.count + 1

    def _guard(self, statement: str, every: list[str], at: int) -> list[str]:
        """A check against a list or pattern: with an early exit the value is safe afterwards, otherwise inside the block."""
        test = re.match(r"^\s*(?:}\s*)?(?:else\s+)?(?:if|unless|elif)\b(.*)", statement)
        if not test or not re.search(r"\bin\b|includes|contains|matches|\.test\s*\(|preg_match|re\.(?:full)?match|startswith|startsWith|HasPrefix|in_array|isdigit|isalnum|ctype_|allowed|IsLocal|\bhas\s*\(", test.group(1)):
            return []
        names = [n for n in self.tainted if re.search(rf"(?<![\w.])\$?{re.escape(n)}(?![\w$])", test.group(1))]
        refused = re.search(r"\bin\s+([\w.]+)\s*:?\s*$|([\w$.]+)\.(?:contains|includes|has)\s*\(\s*[\w$.]+\s*\)|\bin_array\s*\(()", test.group(1))
        if refused and (refused.group(1) or refused.group(2) or "").split(".")[0] not in names and not re.search(r"\bnot\b|!|\bunless\b", statement) and (_leaves(test.group(1)) or self._block_leaves(statement, every, at)):
            return []  # a list of refused values: everything else still gets through
        if names and (_leaves(test.group(1)) or self._block_leaves(statement, every, at)):
            for name in names:
                self.tainted.pop(name)
                for basis in list(self.tainted):  # url = urlparse(address); a check of url is a check of address
                    if re.search(rf"(?i)(?:url|uri|path)\w*\s*\(\s*\$?{re.escape(basis)}\s*\)", self.made.get(name, "")):
                        self.tainted.pop(basis)
            return []
        return [] if re.search(r"\bnot\b|!", test.group(1)) else names

    def _block_leaves(self, statement: str, every: list[str], at: int) -> bool:
        """Whether the block of an "if" ends the function or the round of the loop."""
        last = ""
        if self.language in ("python", "ruby"):
            indent = len(statement) - len(statement.lstrip())
            for follower in every[at + 1 : at + 40]:
                if len(follower) - len(follower.lstrip()) <= indent:
                    break
                last = follower
            return _leaves(" " + last.strip())
        if "{" not in statement:
            return at + 1 < len(every) and "{" not in every[at + 1] and _leaves(" " + every[at + 1].strip())
        depth = 1
        for follower in every[at + 1 : at + 40]:
            bare = re.sub(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", '""', follower)
            depth += bare.count("{") - bare.count("}")
            if depth <= 0 or re.match(r"\s*}", bare) and depth <= 1:
                break
            last = follower
        return _leaves(" " + last.strip())

    def _assign(self, statement: str, conditional: bool) -> None:
        plain = re.sub(r"^\s*(?:}\s*)?(?:(?:else\s+)?(?:if|while|for)\b\s*\(.*?\)|else)\s*(?=[\w$]+(?:\[[^\]]*\])*\s*\+?=(?!=))", "", statement) if conditional else statement
        target = re.compile(_ASSIGN[self.language], re.S).match(plain)
        if not target:
            return
        names, index, operator, value = _names(target.group(1)), target.group(2), target.group(3), target.group(4)
        number = self.language in ("java", "csharp") and re.match(_NUMBER, plain)
        origin = NOTHING if number else self._value(value)
        for name in names:
            key = re.fullmatch(rf"\[({_PLAIN})\]", index or "")
            if index:
                if key:
                    self.maps.setdefault(name, {})[re.sub(r"\s+", "", key.group(1))] = origin
                if origin:
                    self._mark(name, self.tainted.get(name, NOTHING) | origin)
                continue
            adds = operator in ("+", ".", "||", "??")
            self.made[name] = (self.made.get(name, "") if adds else "") + " " + value[:400]
            if origin:
                self._mark(name, (self.tainted.get(name, NOTHING) if adds else NOTHING) | origin)
                if adds:
                    self.tainted[name] = replace(self.tainted[name], text=True)
                if not adds:
                    self.lists.pop(name, None)
                    self.maps.pop(name, None)
            elif not adds:
                self._clear(name, conditional)
            if not adds and re.match(r"\s*(?:\[\s*\]|\{\s*\}|\[\s*\"|list\(\)|dict\(\)|array\(\)|new\s+[\w.]*(?:List|Map|Vector|Dictionary|Set)\b|(?:\w+\.)?ConfigParser\(\))", value):
                self.lists[name], self.maps[name] = [], {}
                if re.match(r"\s*\[\s*[\"']", value):
                    self.lists.pop(name)

    def _fill(self, statement: str) -> None:
        """x.add(value), x.put(key, value), x.append(value), x.remove(0) and so on."""
        for match in re.finditer(r"(?<![\w$.])\$?([A-Za-z_$][\w$]*)(?:\.|->)(add|append|push|put|set|insert|offer|write|writelines|concat|addElement|setProperty|remove|pop|shift|extend|addAll|replace|Add|Append)\s*\(", statement):
            name, call = match.group(1), match.group(2)
            every = arguments(statement, match.end() - 1)
            if call in ("remove", "pop", "shift"):
                box, at = self.lists.get(name), every[0] if every else "0" if call == "shift" else "-1"
                if box and re.fullmatch(r"-?\d+", at) and -len(box) <= int(at) < len(box):
                    box.pop(int(at))
                continue
            if not every or call in ("write", "writelines") and not re.search(r"StringIO|BytesIO|StringWriter|Buffer", self.made.get(name, "")):
                continue
            if call == "replace" and "Builder" not in self.made.get(name, "") + statement:
                continue
            origin = NOTHING
            for piece in every:
                origin |= self._value(piece)
            self.made[name] = self.made.get(name, "") + " " + " ".join(every)[:300]
            if call in ("put", "set", "setProperty") and len(every) > 1 and all(re.fullmatch(_PLAIN, x) for x in every[:-1]):
                self.maps.setdefault(name, {})[re.sub(r"\s+", "", ",".join(every[:-1]))] = self._value(every[-1])
            elif name in self.lists:
                if len(every) == 1 and call in ("add", "append", "push", "Add"):
                    self.lists[name].append(origin)
                else:
                    self.lists.pop(name)
            if origin:
                self._mark(name, self.tainted.get(name, NOTHING) | origin)

    def _loop(self, statement: str) -> None:
        loop = re.search(r"\bfor\s*\(?\s*(?:(?:const|let|var|final)\s+)?(?:[\w<>.]+\s+)?\$?(\w+)\s*(?::|\bin\b|\bof\b)\s*(.+)$|\bforeach\s*\((.*?)\bas\s+(?:\$\w+\s*=>\s*)?\$(\w+)|\bforeach\s*\(\s*\w+\s+(\w+)\s+in\s+(.+)$|\bfor\s+(?:\w+\s*,\s*)?(\w+)\s*:?=\s*range\s+(.+)$|([\w.\[\]:]+)\.each\s+do\s*\|(\w+)", statement)
        if not loop:
            return
        groups = loop.groups()
        name, source = next(((a, b) for a, b in ((groups[0], groups[1]), (groups[3], groups[2]), (groups[4], groups[5]), (groups[6], groups[7]), (groups[9], groups[8])) if a and b), ("", ""))
        origin = self.origin(source) if name else NOTHING
        if origin:
            self._mark(name, origin)

    def _sinks(self, number: int, statement: str) -> None:
        about = statement + " " + " ".join(self.made[n] for n in dict.fromkeys(re.findall(r"[A-Za-z_]\w*", statement)) if n in self.made)[:4000]
        for sink in SINKS[self.language]:
            if (sink.must and not re.search(sink.must, about)) or (sink.unless and re.search(sink.unless, statement)):
                continue
            hit = NOTHING
            for match in re.finditer(sink.pattern, statement):
                if sink.inline:
                    pieces = [re.sub(r"^\s*session\[|\]\s*=", " ", match.group()) if sink.kind == "session" else match.group()]
                else:
                    opening = statement.find("(", match.end() - 1)
                    every = arguments(statement, opening) if opening >= 0 else []
                    pieces = every if sink.argument is None else every[sink.argument : sink.argument + 1]
                for piece in pieces:
                    if self.language == "python" and sink.argument is not None:
                        if re.match(r"\w+\s*=(?!=)", piece):
                            continue
                    origin = self.origin(piece, sink.clean)
                    if origin and sink.kind not in origin.clean and (not sink.joined or origin.text or re.fullmatch(r"\$?[\w$.]+", piece.strip())) and _fits(sink.kind, piece, origin):
                        hit |= origin
            if self._report(number, sink.kind, hit, statement):
                return
        if self.flask and self.function.routed and re.match(r"\s*return\b", statement) and not re.search(r"jsonify|json\.dumps|application/json|text/plain|render_template|redirect|send_file|make_response", statement):
            page = self.origin(re.sub(r"^\s*return\b", "", statement), _HTML_CLEAN)
            if page.text and page.outside and "xss" not in page.clean and not re.match(r"\s*return\s*[\[{]", statement) and self._report(number, "xss", page, statement):
                return
        for match in re.finditer(r"(?<![\w$])([A-Za-z_]\w*)\s*\(", statement):
            every = arguments(statement, match.end() - 1)
            summary = self._summary(match.group(1), len(every))
            for i, kind in sorted(summary.sinks) if summary else ():
                origin = self._value(every[i]) if i < len(every) else NOTHING
                if kind not in origin.clean and self._report(number, kind, origin, statement, match.group(1)):
                    return

    def _report(self, number: int, kind: str, origin: Origin, statement: str, through: str = "") -> bool:
        if not origin:
            return False
        self.sinks |= {(i, kind) for i in origin.params}
        if not origin.outside or not (self.server or kind == "code"):
            return False
        self.flows.append(Flow(number, kind, origin.outside, statement.strip()[:300], origin.model, through))
        return True


def _leaves(text: str) -> bool:
    return bool(re.search(r"(?:^|[\s{;)])(?:return|raise|throw|(?:self\.|flask\.)?abort|(?:sys\.|process\.|os\.)?_?exit|die|continue|next)\b", text))


def _fits(kind: str, piece: str, origin: Origin) -> bool:
    if origin.model and kind not in ("sql", "command", "code", "xss", "template", "path", "ssrf"):
        return False
    if kind == "nosql" and re.search(r"\bparams\b|\bheaders\b", origin.outside) and "$where" not in piece:
        return False  # always text, never an object
    if kind == "redirect" and re.match(r"\s*(?:[f$]?[\"'`]/[\w-]|(?i:location)[^+.$]*:\s*/[\w-])", piece):
        return False  # a fixed path of the own site in front
    if kind == "ssrf" and re.match(r"\s*[f$]?[\"'`]https?://[\w.-]+/", piece):
        return False  # the host is fixed
    return True


def _is_server(text: str, language: str) -> bool:
    return language != "javascript" or bool(re.search(r"\b(?:express|koa|fastify|hapi|http|next|nest\w*|apollo-server)\b[\"']|require\s*\(|\bmodule\.exports|\bprocess\.env|\bexports\.handler|\bres\.(?:send|json|end|status)\b", text))


def analyse(text: str, language: str, shared: Known | None = None) -> tuple[list[Flow], Known]:
    """(flows, summary of every function). ``text`` must already be without comments."""
    if language not in SOURCES or language not in SINKS:
        return [], {}
    functions = split_functions(text, language)
    server, flask = _is_server(text, language), language == "python" and bool(re.search(r"\b(?:flask|bottle)\b", text))
    known: Known = {}
    flows: list[Flow] = []
    for round_ in range(3):  # a helper can use another helper
        flows, fresh = [], {}
        for function in functions:
            reader = _Reader(language, function, known, shared or {}, server, flask)
            reader.read()
            flows += reader.flows
            if function.name:
                key = (function.name, len(function.parameters))
                summary = Summary(reader.returned.outside if not function.routed else "", reader.returned.params, frozenset(reader.sinks), reader.returned.clean)
                old = fresh.get(key)
                fresh[key] = summary if old is None else Summary(old.source or summary.source, old.passes | summary.passes, old.sinks | summary.sinks, old.clean & summary.clean)
        if fresh == known:
            break
        known = fresh
    return sorted(dict.fromkeys(flows), key=lambda f: f.line), known


def find_flows(text: str, language: str, shared: Known | None = None) -> list[Flow]:
    return analyse(text, language, shared)[0]


def merge(summaries: list[Known]) -> Known:
    """Summaries of a whole project. Functions of the same name count only when they behave the same."""
    out: Known = {}
    conflicts = set()
    for known in summaries:
        for key, summary in known.items():
            if key in out and out[key] != summary:
                conflicts.add(key)
            out.setdefault(key, summary)
    return {k: v for k, v in out.items() if k not in conflicts}


_RANDOM = {
    "python": r"(?<![\w.])(?:random|np\.random|numpy\.random)\.(?!SystemRandom|seed|shuffle)\w+\s*\(|(?<![\w.])(?:randint|randrange)\s*\(", "javascript": r"\bMath\.random\s*\(", "php": r"(?<![\w>:$])(?:rand|mt_rand|uniqid|lcg_value|str_shuffle)\s*\(",
    "java": r"\bnew\s+(?:java\.util\.)?Random\s*\(|\bMath\.random\s*\(|\bThreadLocalRandom\.current\s*\(|\bRandomStringUtils\.random\w*\s*\(", "go": r"(?<![\w.])rand\.(?:Int\w*|Uint\w*|Float\w*|Perm|New)\s*\(", "ruby": r"(?<![\w.])rand\b\s*\(?|\bRandom\.(?:rand|new)\b", "csharp": r"\bnew\s+(?:System\.)?Random\s*\(|\bRandom\.Shared\b",
}
_SECRET_NAME = r"(?i)(?:^|[a-z_])(?:token|secret|passw(?:or)?d|passcode|otp|nonce|csrf|salt|session_?(?:id|key|token)|api_?key|auth_?(?:key|code)|reset_?(?:code|key)|verification_?code|remember_?me)(?:$|[a-z_\d])"
_SECRET_USE = r"(?i)\.set_cookie\s*\(|\bsetcookie\s*\(|\bnew\s+[\w.]*Cookie\s*\(|\b\w*session\w*\s*\[[^\]]+\]\s*=(?!=)|\.getSession\s*\([^)]*\)\.setAttribute|\bres\.cookie\s*\(|\bcookies\s*\[[^\]]+\]\s*="


def find_weak_random(text: str, language: str) -> list[tuple[int, str]]:
    """Guessable random numbers that end up in a cookie, a session or a variable with a secret-like name."""
    if language not in _RANDOM or language not in _FUNCTION:
        return []
    weak, out = re.compile(_RANDOM[language]), []
    if not weak.search(text):
        return []
    assign = re.compile(_ASSIGN[language], re.S)
    for function in split_functions(text, language):
        origin: dict[str, tuple[int, str]] = {}
        secret_function = re.search(_SECRET_NAME, function.name)
        for number, statement in function.body:
            target = assign.match(statement)
            value = target.group(4) if target else statement
            found = (number, statement.strip()[:300]) if weak.search(value) else next((o for n, o in origin.items() if re.search(rf"(?<![\w.]){re.escape(n)}(?!\w)", _code_parts(value, language))), None)
            names = _names(target.group(1)) if target else []
            filled = re.search(r"(?<![\w.])\$?(\w+)(?:\.|->)(?:append|add|push|nextBytes|NextBytes)\s*\(", statement)
            if found and re.search(r"\.[nN]extBytes", statement):
                names = re.findall(r"[nN]extBytes\s*\(\s*(\w+)", statement)
            elif filled and found:
                names = [filled.group(1)]
            if not found:
                continue
            for name in names:
                origin[name] = found
            if any(re.search(_SECRET_NAME, n) for n in names) or re.search(_SECRET_USE, statement) or secret_function and re.match(r"\s*return\b", statement):
                out.append(found)
    return list(dict.fromkeys(out))
