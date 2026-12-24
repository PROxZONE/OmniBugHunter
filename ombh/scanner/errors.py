"""Error messages that reveal which component handled a value.

Each entry is specific to one product, so a page that merely mentions "MySQL" does not match.
"""

from __future__ import annotations

import html
import re

_RAW: dict[str, dict[str, tuple[str, ...]]] = {
    "sql": {
        "MySQL/MariaDB": (
            r"You have an error in your SQL syntax",
            r"check the manual that corresponds to your (?:MySQL|MariaDB) server version",
            r"(?:Warning|Fatal error)\W.{0,40}\bmysqli?_\w+\(",
            r"Unknown column '[^']+' in '(?:where|order|field|group|on)",
            r"com\.mysql\.(?:cj\.)?jdbc|org\.mariadb\.jdbc|MySQLSyntaxErrorException",
            r"pymysql\.err\.|MySQLdb\._exceptions|mysql\.connector\.errors|ER_PARSE_ERROR",
        ),
        "PostgreSQL": (
            r"unterminated quoted string at or near",
            r"syntax error at or near \"",
            r"\bpg_(?:query|exec|prepare)\(\)",
            r"org\.postgresql\.util\.PSQLException|psycopg2?\.errors\.|Npgsql\.\w+Exception|PG::\w*Error",
            r"invalid input syntax for (?:type )?(?:integer|numeric|uuid|bigint)",
        ),
        "Microsoft SQL Server": (
            r"Unclosed quotation mark after the character string",
            r"Incorrect syntax near (?:'|the keyword)",
            r"Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver|SQL Server Native Client",
            r"(?:System|Microsoft)\.Data\.SqlClient\.SqlException|SQLServerException",
            r"Conversion failed when converting the \w+ value",
        ),
        "Oracle": (
            r"\bORA-\d{5}\b",
            r"\bPLS-\d{5}\b",
            r"quoted string not properly terminated|SQL command not properly ended",
            r"oracle\.jdbc\.|OracleException|cx_Oracle\.\w*Error|oracledb\.exceptions",
        ),
        "SQLite": (
            r"sqlite3\.(?:Operational|Programming|Database)Error|SQLite3::SQLException|SQLITE_ERROR",
            r"unrecognized token: \"",
            r"near \"[^\"]{0,80}\": syntax error",
            r"org\.sqlite\.|System\.Data\.SQLite\.|Microsoft\.Data\.Sqlite\.|SQLiteException",
        ),
        "IBM Db2": (r"DB2 SQL error|com\.ibm\.db2\.jcc|SQLCODE=-\d+|\bSQL0104N\b|CLI Driver\]\[DB2",),
        "Microsoft Access": (
            r"Microsoft JET Database Engine|ODBC Microsoft Access|Microsoft Access Driver",
            r"Syntax error (?:\(missing operator\) )?in (?:string in )?query expression",
        ),
        "Informix": (r"com\.informix\.jdbc|Informix ODBC Driver|IfxException",),
        "Sybase": (r"com\.sybase\.jdbc|SybSQLException|Sybase message:",),
        "H2/HSQLDB/Derby": (r"org\.h2\.jdbc\.Jdbc|org\.hsqldb\.|org\.apache\.derby\.|Unexpected end of command in statement",),
        "Firebird": (r"Dynamic SQL Error|org\.firebirdsql\.",),
        "ClickHouse": (r"DB::Exception: Syntax error",),
        "SQL database": (
            r"SQLSTATE\[\w{5}\]",
            r"sqlalchemy\.exc\.(?:Operational|Programming|Data)Error|ActiveRecord::StatementInvalid",
            r"org\.hibernate\.(?:QueryException|exception\.SQLGrammarException|hql\.internal)|QuerySyntaxException",
            r"java\.sql\.SQL(?:SyntaxError)?Exception|SequelizeDatabaseError|Doctrine\\DBAL\\",
        ),
    },
    "xpath": {
        "libxml2 (lxml)": (r"XPathEvalError|XPathSyntaxError|xmlXPathEval|xmlXPathCompOpEval",),
        "PHP": (r"SimpleXMLElement::xpath\(\)|DOMXPath::(?:query|evaluate)\(\)",),
        "Java": (r"javax\.xml\.xpath\.XPathExpressionException|org\.apache\.xpath\.|net\.sf\.saxon\.trans\.XPathException",),
        ".NET": (r"System\.Xml\.XPath\.XPathException|Expression must evaluate to a node-set",),
        "elementpath": (r"ElementPath(?:Syntax|Type|Name)Error|\berr:XP(?:ST|TY|DY)\d{4}\b",),
        "Nokogiri": (r"Nokogiri::XML::XPath::SyntaxError",),
        "MSXML": (r"msxml[346]\.dll.{0,200}(?:XPath|token|expression)",),
    },
    "ldap": {
        "PHP": (r"\bldap_(?:search|list|read|bind)\(\):? ",),
        "Java JNDI": (r"javax\.naming\.(?:directory\.)?\w+Exception|com\.sun\.jndi\.ldap",),
        "Active Directory": (r"\bLdapErr: DSID-|System\.DirectoryServices\.|The \(&?\(?.{0,80} search filter is invalid|The search filter is invalid",),
        "Python": (r"ldap3?\.\w*(?:FILTER_ERROR|InvalidFilterError)|LDAPInvalidFilterError|malformed filter",),
        "LDAP server": (r"Bad search filter|Invalid DN syntax|LDAPException|LDAP error: |unbalanced parenthes[ei]s in filter",),
    },
    "nosql": {
        "MongoDB": (
            r"Mongo(?:Server|Network|Parse)?Error|com\.mongodb\.|pymongo\.errors\.|MongoDB\\Driver\\Exception",
            r"unknown (?:top level )?operator: \$|CastError: Cast to|BSON(?:Type)?Error|\bE11000 duplicate key",
        ),
        "Elasticsearch/OpenSearch": (r"search_phase_execution_exception|query_shard_exception|json_parse_exception",),
        "Neo4j (Cypher)": (r"Neo\.ClientError\.Statement\.\w+|org\.neo4j\.",),
        "Cassandra": (r"no viable alternative at input|com\.datastax\.\w+\.driver",),
        "CouchDB": (r"\"error\":\"(?:query_parse_error|compilation_error)\"",),
    },
    "template": {
        "Jinja2": (r"jinja2\.exceptions\.\w+",),
        "Django": (r"django\.template\.(?:exceptions|base)\.\w+",),
        "Mako": (r"mako\.exceptions\.\w+",),
        "Tornado": (r"tornado\.template\.ParseError",),
        "Twig": (r"Twig(?:\\Error\\|_Error_)\w+|Unexpected token \".{0,40}\" of value",),
        "Smarty": (r"Smarty(?:Compiler)?Exception|Syntax error in template \"",),
        "Freemarker": (r"freemarker\.(?:core|template)\.\w+",),
        "Velocity": (r"org\.apache\.velocity\.\w+",),
        "Thymeleaf": (r"org\.thymeleaf\.exceptions\.\w+",),
        "Spring EL": (r"org\.springframework\.expression\.\w+|EL\d{4}E:",),
        "Java EL/OGNL": (r"javax\.el\.\w+Exception|ognl\.\w+Exception|com\.opensymphony\.xwork2",),
        "ERB/Slim/Haml": (r"\(erb\):\d+|Slim::Parser::SyntaxError|Haml::SyntaxError",),
        "Handlebars/EJS/Pug": (r"Parse error on line \d+:[\s\S]{0,200}Expecting|ejs:\d+|Pug:\d+:\d+",),
        "Razor": (r"RazorEngine\.|HttpParseException.{0,200}Razor",),
    },
    "command": {
        "POSIX shell": (
            r"(?:^|[\s>])(?:/bin/)?(?:ba|da|z|k|a)?sh: (?:-c: )?(?:line )?\d*:? ?.{0,80}(?:not found|syntax error|unexpected|Unterminated|EOF)",
            r"syntax error near unexpected token|unexpected EOF while looking for matching",
        ),
        "Windows cmd": (r"is not recognized as an internal or external command",),
    },
    "file": {
        "PHP": (r"(?:failed to open stream|Failed opening (?:required )?')|open_basedir restriction in effect",),
        "Python": (r"(?:FileNotFoundError|PermissionError|IsADirectoryError|NotADirectoryError): \[Errno \d+\]",),
        "Java": (r"java\.io\.FileNotFoundException|java\.nio\.file\.\w+Exception",),
        ".NET": (r"System\.IO\.(?:FileNotFound|DirectoryNotFound)Exception|Could not find (?:file|a part of the path) '",),
        "Node.js": (r"\b(?:ENOENT|EACCES|EISDIR): [\w ,]+, (?:open|stat|scandir|read)\b",),
        "Ruby/Go/other": (r"Errno::E(?:NOENT|ACCES|ISDIR)|open [^\s:]{1,200}: (?:no such file or directory|permission denied|is a directory)",),
    },
    "deserialization": {
        "PHP": (r"\bunserialize\(\): Error at offset|__PHP_Incomplete_Class",),
        "Java": (r"java\.io\.(?:StreamCorrupted|InvalidClass|OptionalData|NotSerializable)Exception|java\.lang\.ClassNotFoundException",),
        "Python pickle": (r"_?pickle\.UnpicklingError|pickle data was truncated|invalid load key, '",),
        "PyYAML": (r"yaml\.(?:constructor|scanner|parser|composer|reader)\.\w+Error",),
        "Ruby": (r"incompatible marshal file format|marshal data too short|dump format error|Psych::\w+",),
        ".NET": (r"System\.Runtime\.Serialization\.SerializationException|End of Stream encountered before parsing was completed",),
    },
    "xml": {
        "libxml2 (lxml)": (r"lxml\.etree\.XMLSyntaxError|Start tag expected, '<' not found|failed to load external entity",),
        "Python": (r"xml\.(?:etree\.ElementTree\.ParseError|parsers\.expat\.ExpatError|sax\._exceptions\.\w+)|defusedxml\.",),
        "PHP": (r"(?:simplexml_load_string|DOMDocument::loadXML|XMLReader::read)\(\)",),
        "Java": (r"org\.xml\.sax\.SAXParseException|javax\.xml\.stream\.XMLStreamException",),
        ".NET": (r"System\.Xml\.XmlException",),
        "Ruby": (r"Nokogiri::XML::SyntaxError|REXML::ParseException",),
    },
}

PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    kind: tuple((product, re.compile(pattern, re.I)) for product, patterns in products.items() for pattern in patterns)
    for kind, products in _RAW.items()
}


def find_error(kind: str, body: str) -> tuple[str, str]:
    """(product, message excerpt) of the first match, or ("", "")."""
    if not body:
        return "", ""
    for text in (body, html.unescape(body)) if "&" in body else (body,):
        for product, pattern in PATTERNS[kind]:
            match = pattern.search(text)
            if match:
                start, end = max(0, match.start() - 60), min(len(text), match.end() + 120)
                return product, " ".join(text[start:end].split())
    return "", ""


def new_error(kind: str, body: str, *baselines: str) -> tuple[str, str]:
    """Like ``find_error``, but ignores messages the untouched page already shows."""
    product, excerpt = find_error(kind, body)
    if product and any(find_error(kind, b)[0] for b in baselines):
        return "", ""
    return product, excerpt


def evaluated_identifier(body: str, name: str) -> str:
    """Language whose interpreter complained about ``name``, proving the value ran as code."""
    text = html.unescape(body)
    token = re.escape(name)
    for language, pattern in (
        ("Python", rf"NameError: name '{token}' is not defined|name '{token}' is not defined"),
        ("JavaScript", rf"\b{token} is not defined|Can't find variable: {token}"),
        ("Ruby", rf"undefined local variable or method [`']{token}'"),
        ("PHP", rf"Undefined constant \"?{token}\"?|Use of undefined constant {token}"),
        ("Perl", rf"Bareword \"{token}\" not allowed"),
        ("Java/Groovy", rf"No such property: {token}\b|Undefined variable: {token}\b"),
    ):
        if re.search(pattern, text):
            return language
    return ""
