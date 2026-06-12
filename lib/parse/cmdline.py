#!/usr/bin/env python

"""
Copyright (c) 2006-2025 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from __future__ import print_function

import os
import re
import shlex
import sys

try:
    from optparse import OptionError as ArgumentError
    from optparse import OptionGroup
    from optparse import OptionParser as ArgumentParser
    from optparse import SUPPRESS_HELP as SUPPRESS

    ArgumentParser.add_argument = ArgumentParser.add_option

    def _add_argument_group(self, *args, **kwargs):
        return self.add_option_group(OptionGroup(self, *args, **kwargs))

    ArgumentParser.add_argument_group = _add_argument_group

    def _add_argument(self, *args, **kwargs):
        return self.add_option(*args, **kwargs)

    OptionGroup.add_argument = _add_argument

except ImportError:
    from argparse import ArgumentParser
    from argparse import ArgumentError
    from argparse import SUPPRESS

finally:
    def get_actions(instance):
        for attr in ("option_list", "_group_actions", "_actions"):
            if hasattr(instance, attr):
                return getattr(instance, attr)

    def get_groups(parser):
        return getattr(parser, "option_groups", None) or getattr(parser, "_action_groups")

    def get_all_options(parser):
        retVal = set()

        for option in get_actions(parser):
            if hasattr(option, "option_strings"):
                retVal.update(option.option_strings)
            else:
                retVal.update(option._long_opts)
                retVal.update(option._short_opts)

        for group in get_groups(parser):
            for option in get_actions(group):
                if hasattr(option, "option_strings"):
                    retVal.update(option.option_strings)
                else:
                    retVal.update(option._long_opts)
                    retVal.update(option._short_opts)

        return retVal

from lib.core.common import checkOldOptions
from lib.core.common import checkSystemEncoding
from lib.core.common import dataToStdout
from lib.core.common import expandMnemonics
from lib.core.common import getSafeExString
from lib.core.compat import xrange
from lib.core.convert import getUnicode
from lib.core.data import cmdLineOptions
from lib.core.data import conf
from lib.core.data import logger
from lib.core.defaults import defaults
from lib.core.dicts import DEPRECATED_OPTIONS
from lib.core.enums import AUTOCOMPLETE_TYPE
from lib.core.exception import SqlmapShellQuitException
from lib.core.exception import SqlmapSilentQuitException
from lib.core.exception import SqlmapSyntaxException
from lib.core.option import _createHomeDirectories
from lib.core.settings import BASIC_HELP_ITEMS
from lib.core.settings import DUMMY_URL
from lib.core.settings import IGNORED_OPTIONS
from lib.core.settings import INFERENCE_UNKNOWN_CHAR
from lib.core.settings import IS_WIN
from lib.core.settings import MAX_HELP_OPTION_LENGTH
from lib.core.settings import VERSION_STRING
from lib.core.shell import autoCompletion
from lib.core.shell import clearHistory
from lib.core.shell import loadHistory
from lib.core.shell import saveHistory
from thirdparty.six.moves import input as _input

def cmdLineParser(argv=None):
    """
    This function parses the command line parameters and arguments
    """

    if not argv:
        argv = sys.argv

    checkSystemEncoding()

    # Reference: https://stackoverflow.com/a/4012683 (Note: previously used "...sys.getfilesystemencoding() or UNICODE_ENCODING")
    _ = getUnicode(os.path.basename(argv[0]), encoding=sys.stdin.encoding)

    usage = "%s%s [options]" % ("%s " % os.path.basename(sys.executable) if not IS_WIN else "", "\"%s\"" % _ if " " in _ else _)
    parser = ArgumentParser(usage=usage)

    try:
        parser.add_argument("--hh", dest="advancedHelp", action="store_true",
            help="显示高级帮助信息并退出")

        parser.add_argument("--version", dest="showVersion", action="store_true",
            help="显示程序的版本号并退出")

        parser.add_argument("-v", dest="verbose", type=int,
            help="详细级别: 0-6 (默认 %d)" % defaults.verbose)

        # Target options
        target = parser.add_argument_group("目标", "必须至少提供以下选项之一来指定目标")

        target.add_argument("-u", "--url", dest="url",
            help="目标 URL (例如 \"http://www.site.com/vuln.php?id=1\")")

        target.add_argument("-d", dest="direct",
            help="用于直接数据库连接的连接字符串")

        target.add_argument("-l", dest="logFile",
            help="从 Burp 或 WebScarab 代理日志文件解析目标")

        target.add_argument("-m", dest="bulkFile",
            help="扫描文本文件中给出的多个目标 ")

        target.add_argument("-r", dest="requestFile",
            help="从文件加载 HTTP 请求")

        target.add_argument("-g", dest="googleDork",
            help="将 Google dork 结果作为目标 URL 处理")

        target.add_argument("-c", dest="configFile",
            help="从配置 INI 文件加载选项")

        # Request options
        request = parser.add_argument_group("请求", "这些选项可用于指定如何连接到目标 URL")

        request.add_argument("-A", "--user-agent", dest="agent",
            help="HTTP User-Agent 头部值")

        request.add_argument("-H", "--header", dest="header",
            help="额外的头部 (例如 \"X-Forwarded-For: 127.0.0.1\")")

        request.add_argument("--method", dest="method",
            help="强制使用给定的 HTTP 方法 (例如 PUT)")

        request.add_argument("--data", dest="data",
            help="通过 POST 发送的数据字符串 (例如 \"id=1\")")

        request.add_argument("--param-del", dest="paramDel",
            help="用于分隔参数值的字符 (例如 &)")

        request.add_argument("--cookie", dest="cookie",
            help="HTTP Cookie 头部值 (例如 \"PHPSESSID=a8d127e..\")")

        request.add_argument("--cookie-del", dest="cookieDel",
            help="用于分隔 cookie 值的字符 (例如 ;)")

        request.add_argument("--live-cookies", dest="liveCookies",
            help="用于加载最新值的实时 cookies 文件")

        request.add_argument("--load-cookies", dest="loadCookies",
            help="包含 Netscape/wget 格式 cookies 的文件")

        request.add_argument("--drop-set-cookie", dest="dropSetCookie", action="store_true",
            help="忽略响应中的 Set-Cookie 头部")

        request.add_argument("--http2", dest="http2", action="store_true",
            help="使用 HTTP 版本 2（实验性）")

        request.add_argument("--mobile", dest="mobile", action="store_true",
            help="通过 HTTP User-Agent 头部模拟智能手机")

        request.add_argument("--random-agent", dest="randomAgent", action="store_true",
            help="使用随机选择的 HTTP User-Agent 头部值")

        request.add_argument("--host", dest="host",
            help="HTTP Host 头部值")

        request.add_argument("--referer", dest="referer",
            help="HTTP Referer 头部值")

        request.add_argument("--headers", dest="headers",
            help="额外的头部 (例如 \"Accept-Language: fr\nETag: 123\")")

        request.add_argument("--auth-type", dest="authType",
            help="HTTP 认证类型 (Basic, Digest, Bearer, ...)")

        request.add_argument("--auth-cred", dest="authCred",
            help="HTTP 认证凭据 (name:password)")

        request.add_argument("--auth-file", dest="authFile",
            help="HTTP 认证 PEM 证书/私钥文件")

        request.add_argument("--abort-code", dest="abortCode",
            help="遇到（有问题的）HTTP 错误代码时中止 (例如 401)")

        request.add_argument("--ignore-code", dest="ignoreCode",
            help="忽略（有问题的）HTTP 错误代码 (例如 401)")

        request.add_argument("--ignore-proxy", dest="ignoreProxy", action="store_true",
            help="忽略系统默认代理设置")

        request.add_argument("--ignore-redirects", dest="ignoreRedirects", action="store_true",
            help="忽略重定向尝试")

        request.add_argument("--ignore-timeouts", dest="ignoreTimeouts", action="store_true",
            help="忽略连接超时")

        request.add_argument("--proxy", dest="proxy",
            help="使用代理连接目标 URL")

        request.add_argument("--proxy-cred", dest="proxyCred",
            help="代理认证凭据 (name:password)")

        request.add_argument("--proxy-file", dest="proxyFile",
            help="从文件加载代理列表")

        request.add_argument("--proxy-freq", dest="proxyFreq", type=int,
            help="从给定列表更换代理之间的请求数")

        request.add_argument("--tor", dest="tor", action="store_true",
            help="使用 Tor 匿名网络")

        request.add_argument("--tor-port", dest="torPort",
            help="设置非默认的 Tor 代理端口")

        request.add_argument("--tor-type", dest="torType",
            help="设置 Tor 代理类型 (HTTP, SOCKS4 或 SOCKS5（默认）)")

        request.add_argument("--check-tor", dest="checkTor", action="store_true",
            help="检查 Tor 是否被正确使用")

        request.add_argument("--delay", dest="delay", type=float,
            help="每个 HTTP 请求之间的延迟秒数")

        request.add_argument("--timeout", dest="timeout", type=float,
            help="Seconds to wait before timeout connection (default %d)" % defaults.timeout)

        request.add_argument("--retries", dest="retries", type=int,
            help="Retries when the connection timeouts (default %d)" % defaults.retries)

        request.add_argument("--retry-on", dest="retryOn",
            help="当内容匹配正则时重试请求 (例如 \"drop\")")

        request.add_argument("--randomize", dest="rParam",
            help="随机更改给定参数的值")

        request.add_argument("--safe-url", dest="safeUrl",
            help="测试期间需要频繁访问的 URL 地址")

        request.add_argument("--safe-post", dest="safePost",
            help="发送到安全 URL 的 POST 数据")

        request.add_argument("--safe-req", dest="safeReqFile",
            help="从文件加载安全 HTTP 请求")

        request.add_argument("--safe-freq", dest="safeFreq", type=int,
            help="访问安全 URL 之间的常规请求数")

        request.add_argument("--skip-urlencode", dest="skipUrlEncode", action="store_true",
            help="跳过 payload 数据的 URL 编码")

        request.add_argument("--csrf-token", dest="csrfToken",
            help="用于保存 anti-CSRF 令牌的参数")

        request.add_argument("--csrf-url", dest="csrfUrl",
            help="用于提取 anti-CSRF 令牌的访问 URL 地址")

        request.add_argument("--csrf-method", dest="csrfMethod",
            help="访问 anti-CSRF 令牌页面时使用的 HTTP 方法")

        request.add_argument("--csrf-data", dest="csrfData",
            help="访问 anti-CSRF 令牌页面时发送的 POST 数据")

        request.add_argument("--csrf-retries", dest="csrfRetries", type=int,
            help="Retries for anti-CSRF token retrieval (default %d)" % defaults.csrfRetries)

        request.add_argument("--force-ssl", dest="forceSSL", action="store_true",
            help="强制使用 SSL/HTTPS")

        request.add_argument("--chunked", dest="chunked", action="store_true",
            help="使用 HTTP 分块传输编码的 (POST) 请求")

        request.add_argument("--hpp", dest="hpp", action="store_true",
            help="使用 HTTP 参数污染方法")

        request.add_argument("--eval", dest="evalCode",
            help="在请求前求值所提供的 Python 代码 (例如 \"import hashlib;id2=hashlib.md5(id).hexdigest()\")")

        # Optimization options
        optimization = parser.add_argument_group("优化", "这些选项可用于优化 sqlmap 的性能")

        optimization.add_argument("-o", dest="optimize", action="store_true",
            help="开启所有优化开关")

        optimization.add_argument("--predict-output", dest="predictOutput", action="store_true",
            help="预测常见查询的输出")

        optimization.add_argument("--keep-alive", dest="keepAlive", action="store_true",
            help="使用持久 HTTP(s) 连接")

        optimization.add_argument("--null-connection", dest="nullConnection", action="store_true",
            help="在没有实际 HTTP 响应主体的情况下获取页面长度")

        optimization.add_argument("--threads", dest="threads", type=int,
            help="Max number of concurrent HTTP(s) requests (default %d)" % defaults.threads)

        # Injection options
        injection = parser.add_argument_group("注入", "这些选项可用于指定要测试的参数、提供自定义注入 payload 以及可选的篡改脚本")

        injection.add_argument("-p", dest="testParameter",
            help="可测试的参数")

        injection.add_argument("--skip", dest="skip",
            help="跳过对给定参数的测试")

        injection.add_argument("--skip-static", dest="skipStatic", action="store_true",
            help="跳过对似乎不是动态的参数的测试")

        injection.add_argument("--param-exclude", dest="paramExclude",
            help="用于从测试中排除参数的正则 (例如 \"ses\")")

        injection.add_argument("--param-filter", dest="paramFilter",
            help="按位置选择可测试的参数 (例如 \"POST\")")

        injection.add_argument("--dbms", dest="dbms",
            help="将后端 DBMS 强制设为所提供的值")

        injection.add_argument("--dbms-cred", dest="dbmsCred",
            help="DBMS 认证凭据 (user:password)")

        injection.add_argument("--os", dest="os",
            help="将后端 DBMS 操作系统强制设为所提供的值")

        injection.add_argument("--invalid-bignum", dest="invalidBignum", action="store_true",
            help="使用大数字使值无效")

        injection.add_argument("--invalid-logical", dest="invalidLogical", action="store_true",
            help="使用逻辑运算使值无效")

        injection.add_argument("--invalid-string", dest="invalidString", action="store_true",
            help="使用随机字符串使值无效")

        injection.add_argument("--no-cast", dest="noCast", action="store_true",
            help="关闭 payload 类型转换机制")

        injection.add_argument("--no-escape", dest="noEscape", action="store_true",
            help="关闭字符串转义机制")

        injection.add_argument("--prefix", dest="prefix",
            help="注入 payload 前缀字符串")

        injection.add_argument("--suffix", dest="suffix",
            help="注入 payload 后缀字符串")

        injection.add_argument("--tamper", dest="tamper",
            help="使用给定脚本篡改注入数据")

        # Detection options
        detection = parser.add_argument_group("检测", "这些选项可用于自定义检测阶段")

        detection.add_argument("--level", dest="level", type=int,
            help="Level of tests to perform (1-5, default %d)" % defaults.level)

        detection.add_argument("--risk", dest="risk", type=int,
            help="Risk of tests to perform (1-3, default %d)" % defaults.risk)

        detection.add_argument("--string", dest="string",
            help="查询结果为 True 时匹配的字符串")

        detection.add_argument("--not-string", dest="notString",
            help="查询结果为 False 时匹配的字符串")

        detection.add_argument("--regexp", dest="regexp",
            help="查询结果为 True 时匹配的正则")

        detection.add_argument("--code", dest="code", type=int,
            help="查询结果为 True 时匹配的 HTTP 代码")

        detection.add_argument("--smart", dest="smart", action="store_true",
            help="仅在启发式结果为正时执行彻底测试")

        detection.add_argument("--text-only", dest="textOnly", action="store_true",
            help="仅基于文本内容比较页面")

        detection.add_argument("--titles", dest="titles", action="store_true",
            help="仅基于标题比较页面")

        # Techniques options
        techniques = parser.add_argument_group("技术", "这些选项可用于调整对特定 SQL 注入技术的测试")

        techniques.add_argument("--technique", dest="technique",
            help="SQL injection techniques to use (default \"%s\")" % defaults.technique)

        techniques.add_argument("--time-sec", dest="timeSec", type=int,
            help="Seconds to delay the DBMS response (default %d)" % defaults.timeSec)

        techniques.add_argument("--union-cols", dest="uCols",
            help="用于测试 UNION 查询 SQL 注入的列范围")

        techniques.add_argument("--union-char", dest="uChar",
            help="用于暴力破解列数的字符")

        techniques.add_argument("--union-from", dest="uFrom",
            help="用于 UNION 查询 SQL 注入 FROM 部分的表")

        techniques.add_argument("--union-values", dest="uValues",
            help="用于 UNION 查询 SQL 注入的列值")

        techniques.add_argument("--dns-domain", dest="dnsDomain",
            help="用于 DNS 外带攻击的域名")

        techniques.add_argument("--second-url", dest="secondUrl",
            help="用于搜索二阶响应的结果页面 URL")

        techniques.add_argument("--second-req", dest="secondReq",
            help="从文件加载二阶 HTTP 请求")

        # Fingerprint options
        fingerprint = parser.add_argument_group("Fingerprint")

        fingerprint.add_argument("-f", "--fingerprint", dest="extensiveFp", action="store_true",
            help="执行广泛的 DBMS 版本指纹识别")

        # Enumeration options
        enumeration = parser.add_argument_group("枚举", "这些选项可用于枚举后端数据库管理系统的信息、结构以及表中包含的数据")

        enumeration.add_argument("-a", "--all", dest="getAll", action="store_true",
            help="获取所有内容")

        enumeration.add_argument("-b", "--banner", dest="getBanner", action="store_true",
            help="获取 DBMS banner")

        enumeration.add_argument("--current-user", dest="getCurrentUser", action="store_true",
            help="获取 DBMS 当前用户")

        enumeration.add_argument("--current-db", dest="getCurrentDb", action="store_true",
            help="获取 DBMS 当前数据库")

        enumeration.add_argument("--hostname", dest="getHostname", action="store_true",
            help="获取 DBMS 服务器主机名")

        enumeration.add_argument("--is-dba", dest="isDba", action="store_true",
            help="检测 DBMS 当前用户是否为 DBA")

        enumeration.add_argument("--users", dest="getUsers", action="store_true",
            help="枚举 DBMS 用户")

        enumeration.add_argument("--passwords", dest="getPasswordHashes", action="store_true",
            help="枚举 DBMS 用户的口令哈希")

        enumeration.add_argument("--privileges", dest="getPrivileges", action="store_true",
            help="枚举 DBMS 用户的权限")

        enumeration.add_argument("--roles", dest="getRoles", action="store_true",
            help="枚举 DBMS 用户的角色")

        enumeration.add_argument("--dbs", dest="getDbs", action="store_true",
            help="枚举 DBMS 数据库")

        enumeration.add_argument("--tables", dest="getTables", action="store_true",
            help="枚举 DBMS 数据库的表")

        enumeration.add_argument("--columns", dest="getColumns", action="store_true",
            help="枚举 DBMS 数据库表的列")

        enumeration.add_argument("--schema", dest="getSchema", action="store_true",
            help="枚举 DBMS 架构")

        enumeration.add_argument("--count", dest="getCount", action="store_true",
            help="获取表的条目数")

        enumeration.add_argument("--dump", dest="dumpTable", action="store_true",
            help="导出 DBMS 数据库表的条目")

        enumeration.add_argument("--dump-all", dest="dumpAll", action="store_true",
            help="导出所有 DBMS 数据库表的条目")

        enumeration.add_argument("--search", dest="search", action="store_true",
            help="搜索列、表和/或数据库名")

        enumeration.add_argument("--comments", dest="getComments", action="store_true",
            help="枚举期间检查 DBMS 注释")

        enumeration.add_argument("--statements", dest="getStatements", action="store_true",
            help="获取在 DBMS 上运行的 SQL 语句")

        enumeration.add_argument("-D", dest="db",
            help="要枚举的 DBMS 数据库")

        enumeration.add_argument("-T", dest="tbl",
            help="要枚举的 DBMS 数据库表")

        enumeration.add_argument("-C", dest="col",
            help="要枚举的 DBMS 数据库表列")

        enumeration.add_argument("-X", dest="exclude",
            help="不枚举的 DBMS 数据库标识符")

        enumeration.add_argument("-U", dest="user",
            help="要枚举的 DBMS 用户")

        enumeration.add_argument("--exclude-sysdbs", dest="excludeSysDbs", action="store_true",
            help="枚举表时排除 DBMS 系统数据库")

        enumeration.add_argument("--pivot-column", dest="pivotColumn",
            help="主元列名")

        enumeration.add_argument("--where", dest="dumpWhere",
            help="导出表时使用 WHERE 条件")

        enumeration.add_argument("--start", dest="limitStart", type=int,
            help="要获取的第一条导出表条目")

        enumeration.add_argument("--stop", dest="limitStop", type=int,
            help="要获取的最后一条导出表条目")

        enumeration.add_argument("--first", dest="firstChar", type=int,
            help="要获取的查询输出的第一个字符")

        enumeration.add_argument("--last", dest="lastChar", type=int,
            help="要获取的查询输出的最后一个字符")

        enumeration.add_argument("--sql-query", dest="sqlQuery",
            help="要执行的 SQL 语句")

        enumeration.add_argument("--sql-shell", dest="sqlShell", action="store_true",
            help="提供交互式 SQL shell")

        enumeration.add_argument("--sql-file", dest="sqlFile",
            help="执行给定文件中的 SQL 语句")

        # Brute force options
        brute = parser.add_argument_group("暴力破解", "这些选项可用于运行暴力破解检查")

        brute.add_argument("--common-tables", dest="commonTables", action="store_true",
            help="检查常见表是否存在")

        brute.add_argument("--common-columns", dest="commonColumns", action="store_true",
            help="检查常见列是否存在")

        brute.add_argument("--common-files", dest="commonFiles", action="store_true",
            help="检查常见文件是否存在")

        # User-defined function options
        udf = parser.add_argument_group("用户自定义函数注入", "这些选项可用于创建自定义用户函数")

        udf.add_argument("--udf-inject", dest="udfInject", action="store_true",
            help="注入自定义用户函数")

        udf.add_argument("--shared-lib", dest="shLib",
            help="共享库的本地路径")

        # File system options
        filesystem = parser.add_argument_group("文件系统访问", "这些选项可用于访问后端数据库管理系统的底层文件系统")

        filesystem.add_argument("--file-read", dest="fileRead",
            help="从后端 DBMS 文件系统读取文件")

        filesystem.add_argument("--file-write", dest="fileWrite",
            help="将本地文件写入后端 DBMS 文件系统")

        filesystem.add_argument("--file-dest", dest="fileDest",
            help="要写入的后端 DBMS 绝对文件路径")

        # Takeover options
        takeover = parser.add_argument_group("操作系统访问", "这些选项可用于访问后端数据库管理系统的底层操作系统")

        takeover.add_argument("--os-cmd", dest="osCmd",
            help="执行操作系统命令")

        takeover.add_argument("--os-shell", dest="osShell", action="store_true",
            help="提供交互式操作系统 shell")

        takeover.add_argument("--os-pwn", dest="osPwn", action="store_true",
            help="提供 OOB shell、Meterpreter 或 VNC")

        takeover.add_argument("--os-smbrelay", dest="osSmb", action="store_true",
            help="一键提供 OOB shell、Meterpreter 或 VNC")

        takeover.add_argument("--os-bof", dest="osBof", action="store_true",
            help="存储过程缓冲区溢出利用")

        takeover.add_argument("--priv-esc", dest="privEsc", action="store_true",
            help="数据库进程用户权限提升")

        takeover.add_argument("--msf-path", dest="msfPath",
            help="Metasploit Framework 安装所在的本地路径")

        takeover.add_argument("--tmp-path", dest="tmpPath",
            help="临时文件目录的远程绝对路径")

        # Windows registry options
        windows = parser.add_argument_group("Windows 注册表访问", "这些选项可用于访问后端数据库管理系统的 Windows 注册表")

        windows.add_argument("--reg-read", dest="regRead", action="store_true",
            help="读取 Windows 注册表键值")

        windows.add_argument("--reg-add", dest="regAdd", action="store_true",
            help="写入 Windows 注册表键值数据")

        windows.add_argument("--reg-del", dest="regDel", action="store_true",
            help="删除 Windows 注册表键值")

        windows.add_argument("--reg-key", dest="regKey",
            help="Windows 注册表键")

        windows.add_argument("--reg-value", dest="regVal",
            help="Windows 注册表键值")

        windows.add_argument("--reg-data", dest="regData",
            help="Windows 注册表键值数据")

        windows.add_argument("--reg-type", dest="regType",
            help="Windows 注册表键值类型")

        # General options
        general = parser.add_argument_group("常规", "这些选项可用于设置一些常规的工作参数")

        general.add_argument("-s", dest="sessionFile",
            help="从存储的 (.sqlite) 文件加载会话")

        general.add_argument("-t", dest="trafficFile",
            help="将所有 HTTP 流量记录到文本文件")

        general.add_argument("--abort-on-empty", dest="abortOnEmpty", action="store_true",
            help="结果为空时中止数据获取")

        general.add_argument("--answers", dest="answers",
            help="设置预定义答案 (例如 \"quit=N,follow=N\")")

        general.add_argument("--base64", dest="base64Parameter",
            help="包含 Base64 编码数据的参数")

        general.add_argument("--base64-safe", dest="base64Safe", action="store_true",
            help="使用 URL 和文件名安全的 Base64 字母表 (RFC 4648)")

        general.add_argument("--batch", dest="batch", action="store_true",
            help="从不询问用户输入，使用默认行为")

        general.add_argument("--binary-fields", dest="binaryFields",
            help="具有二进制值的结果字段 (例如 \"digest\")")

        general.add_argument("--check-internet", dest="checkInternet", action="store_true",
            help="评估目标前检查互联网连接")

        general.add_argument("--cleanup", dest="cleanup", action="store_true",
            help="从 DBMS 清理 sqlmap 特有的 UDF 和表")

        general.add_argument("--crawl", dest="crawlDepth", type=int,
            help="从目标 URL 开始爬取网站")

        general.add_argument("--crawl-exclude", dest="crawlExclude",
            help="用于从爬取中排除页面的正则 (例如 \"logout\")")

        general.add_argument("--csv-del", dest="csvDel",
            help="Delimiting character used in CSV output (default \"%s\")" % defaults.csvDel)

        general.add_argument("--charset", dest="charset",
            help="盲注 SQL 注入字符集 (例如 \"0123456789abcdef\")")

        general.add_argument("--dump-file", dest="dumpFile",
            help="将导出的数据存储到自定义文件")

        general.add_argument("--dump-format", dest="dumpFormat",
            help="导出数据的格式 (CSV（默认）、HTML 或 SQLITE)")

        general.add_argument("--encoding", dest="encoding",
            help="用于数据获取的字符编码 (例如 GBK)")

        general.add_argument("--eta", dest="eta", action="store_true",
            help="为每个输出显示预计完成时间")

        general.add_argument("--flush-session", dest="flushSession", action="store_true",
            help="刷新当前目标的会话文件")

        general.add_argument("--forms", dest="forms", action="store_true",
            help="解析并测试目标 URL 上的表单")

        general.add_argument("--fresh-queries", dest="freshQueries", action="store_true",
            help="忽略会话文件中存储的查询结果")

        general.add_argument("--gpage", dest="googlePage", type=int,
            help="使用指定页码的 Google dork 结果")

        general.add_argument("--har", dest="harFile",
            help="将所有 HTTP 流量记录到 HAR 文件")

        general.add_argument("--hex", dest="hexConvert", action="store_true",
            help="数据获取期间使用十六进制转换")

        general.add_argument("--output-dir", dest="outputDir", action="store",
            help="自定义输出目录路径")

        general.add_argument("--parse-errors", dest="parseErrors", action="store_true",
            help="解析并显示响应中的 DBMS 错误信息")

        general.add_argument("--preprocess", dest="preprocess",
            help="使用给定脚本进行预处理（请求）")

        general.add_argument("--postprocess", dest="postprocess",
            help="使用给定脚本进行后处理（响应）")

        general.add_argument("--repair", dest="repair", action="store_true",
            help="Redump entries having unknown character marker (%s)" % INFERENCE_UNKNOWN_CHAR)

        general.add_argument("--save", dest="saveConfig",
            help="将选项保存到配置 INI 文件")

        general.add_argument("--scope", dest="scope",
            help="用于过滤目标的正则")

        general.add_argument("--skip-heuristics", dest="skipHeuristics", action="store_true",
            help="跳过漏洞的启发式检测")

        general.add_argument("--skip-waf", dest="skipWaf", action="store_true",
            help="跳过 WAF/IPS 防护的启发式检测")

        general.add_argument("--table-prefix", dest="tablePrefix",
            help="Prefix used for temporary tables (default: \"%s\")" % defaults.tablePrefix)

        general.add_argument("--test-filter", dest="testFilter",
            help="按 payload 和/或标题选择测试 (例如 ROW)")

        general.add_argument("--test-skip", dest="testSkip",
            help="按 payload 和/或标题跳过测试 (例如 BENCHMARK)")

        general.add_argument("--time-limit", dest="timeLimit", type=float,
            help="在限定的秒数内运行 (例如 3600)")

        general.add_argument("--unsafe-naming", dest="unsafeNaming", action="store_true",
            help="禁用 DBMS 标识符的转义 (例如 \"user\")")

        general.add_argument("--web-root", dest="webRoot",
            help="Web 服务器文档根目录 (例如 \"/var/www\")")

        # Miscellaneous options
        miscellaneous = parser.add_argument_group("杂项", "这些选项不属于任何其他类别")

        miscellaneous.add_argument("-z", dest="mnemonics",
            help="使用短助记符 (例如 \"flu,bat,ban,tec=EU\")")

        miscellaneous.add_argument("--alert", dest="alert",
            help="发现 SQL 注入时运行主机 OS 命令")

        miscellaneous.add_argument("--beep", dest="beep", action="store_true",
            help="在提问和/或发现漏洞时发出蜂鸣")

        miscellaneous.add_argument("--dependencies", dest="dependencies", action="store_true",
            help="检查缺失的（可选）sqlmap 依赖")

        miscellaneous.add_argument("--disable-coloring", dest="disableColoring", action="store_true",
            help="禁用控制台输出着色")

        miscellaneous.add_argument("--disable-hashing", dest="disableHashing", action="store_true",
            help="禁用对表导出内容的哈希分析")

        miscellaneous.add_argument("--list-tampers", dest="listTampers", action="store_true",
            help="显示可用的 tamper 脚本列表")

        miscellaneous.add_argument("--no-logging", dest="noLogging", action="store_true",
            help="禁用记录到文件")

        miscellaneous.add_argument("--no-truncate", dest="noTruncate", action="store_true",
            help="禁用控制台输出截断 (例如长条目...)")

        miscellaneous.add_argument("--offline", dest="offline", action="store_true",
            help="在离线模式下工作（仅使用会话数据）")

        miscellaneous.add_argument("--purge", dest="purge", action="store_true",
            help="安全地移除 sqlmap 数据目录中的所有内容")

        miscellaneous.add_argument("--results-file", dest="resultsFile",
            help="多目标模式下 CSV 结果文件的位置")

        miscellaneous.add_argument("--shell", dest="shell", action="store_true",
            help="提供交互式 sqlmap shell")

        miscellaneous.add_argument("--tmp-dir", dest="tmpDir",
            help="用于存储临时文件的本地目录")

        miscellaneous.add_argument("--unstable", dest="unstable", action="store_true",
            help="为不稳定连接调整选项")

        miscellaneous.add_argument("--update", dest="updateAll", action="store_true",
            help="更新 sqlmap")

        miscellaneous.add_argument("--wizard", dest="wizard", action="store_true",
            help="面向初学者的简易向导界面")

        # Hidden and/or experimental options
        parser.add_argument("--crack", dest="hashFile",
            help=SUPPRESS)  # "Load and crack hashes from a file (standalone)"

        parser.add_argument("--dummy", dest="dummy", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--yuge", dest="yuge", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--murphy-rate", dest="murphyRate", type=int,
            help=SUPPRESS)

        parser.add_argument("--debug", dest="debug", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--deprecations", dest="deprecations", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--disable-multi", dest="disableMulti", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--disable-precon", dest="disablePrecon", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--disable-stats", dest="disableStats", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--profile", dest="profile", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--localhost", dest="localhost", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--force-dbms", dest="forceDbms",
            help=SUPPRESS)

        parser.add_argument("--force-dns", dest="forceDns", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--force-partial", dest="forcePartial", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--force-pivoting", dest="forcePivoting", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--ignore-stdin", dest="ignoreStdin", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--non-interactive", dest="nonInteractive", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--gui", dest="gui", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--smoke-test", dest="smokeTest", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--vuln-test", dest="vulnTest", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--disable-json", dest="disableJson", action="store_true",
            help=SUPPRESS)

        # API options
        parser.add_argument("--api", dest="api", action="store_true",
            help=SUPPRESS)

        parser.add_argument("--taskid", dest="taskid",
            help=SUPPRESS)

        parser.add_argument("--database", dest="database",
            help=SUPPRESS)

        # Dirty hack to display longer options without breaking into two lines
        if hasattr(parser, "formatter"):
            def _(self, *args):
                retVal = parser.formatter._format_option_strings(*args)
                if len(retVal) > MAX_HELP_OPTION_LENGTH:
                    retVal = ("%%.%ds.." % (MAX_HELP_OPTION_LENGTH - parser.formatter.indent_increment)) % retVal
                return retVal

            parser.formatter._format_option_strings = parser.formatter.format_option_strings
            parser.formatter.format_option_strings = type(parser.formatter.format_option_strings)(_, parser)
        else:
            def _format_action_invocation(self, action):
                retVal = self.__format_action_invocation(action)
                if len(retVal) > MAX_HELP_OPTION_LENGTH:
                    retVal = ("%%.%ds.." % (MAX_HELP_OPTION_LENGTH - self._indent_increment)) % retVal
                return retVal

            parser.formatter_class.__format_action_invocation = parser.formatter_class._format_action_invocation
            parser.formatter_class._format_action_invocation = _format_action_invocation

        # Dirty hack for making a short option '-hh'
        if hasattr(parser, "get_option"):
            option = parser.get_option("--hh")
            option._short_opts = ["-hh"]
            option._long_opts = []
        else:
            for action in get_actions(parser):
                if action.option_strings == ["--hh"]:
                    action.option_strings = ["-hh"]
                    break

        # Dirty hack for inherent help message of switch '-h'
        if hasattr(parser, "get_option"):
            option = parser.get_option("-h")
            option.help = "显示基本帮助信息并退出"
        else:
            for action in get_actions(parser):
                if action.option_strings == ["-h", "--help"]:
                    action.help = "显示基本帮助信息并退出"
                    break

        _ = []
        advancedHelp = True
        extraHeaders = []
        auxIndexes = {}

        # Reference: https://stackoverflow.com/a/4012683 (Note: previously used "...sys.getfilesystemencoding() or UNICODE_ENCODING")
        for arg in argv:
            _.append(getUnicode(arg, encoding=sys.stdin.encoding))

        argv = _
        checkOldOptions(argv)

        if "--gui" in argv:
            from lib.core.gui import runGui

            runGui(parser)

            raise SqlmapSilentQuitException

        elif "--shell" in argv:
            _createHomeDirectories()

            parser.usage = ""
            cmdLineOptions.sqlmapShell = True

            commands = set(("x", "q", "exit", "quit", "clear"))
            commands.update(get_all_options(parser))

            autoCompletion(AUTOCOMPLETE_TYPE.SQLMAP, commands=commands)

            while True:
                command = None
                prompt = "sqlmap > "

                try:
                    # Note: in Python2 command should not be converted to Unicode before passing to shlex (Reference: https://bugs.python.org/issue1170)
                    command = _input(prompt).strip()
                except (KeyboardInterrupt, EOFError):
                    print()
                    raise SqlmapShellQuitException

                command = re.sub(r"(?i)\Anew\s+", "", command or "")

                if not command:
                    continue
                elif command.lower() == "clear":
                    clearHistory()
                    dataToStdout("[i] 历史已清除\n")
                    saveHistory(AUTOCOMPLETE_TYPE.SQLMAP)
                elif command.lower() in ("x", "q", "exit", "quit"):
                    raise SqlmapShellQuitException
                elif command[0] != '-':
                    if not re.search(r"(?i)\A(\?|help)\Z", command):
                        dataToStdout("[!] 提供了无效的选项\n")
                    dataToStdout("[i] 有效示例: '-u http://www.site.com/vuln.php?id=1 --banner'\n")
                else:
                    saveHistory(AUTOCOMPLETE_TYPE.SQLMAP)
                    loadHistory(AUTOCOMPLETE_TYPE.SQLMAP)
                    break

            try:
                for arg in shlex.split(command):
                    argv.append(getUnicode(arg, encoding=sys.stdin.encoding))
            except ValueError as ex:
                raise SqlmapSyntaxException("something went wrong during command line parsing ('%s')" % getSafeExString(ex))

        longOptions = set(re.findall(r"\-\-([^= ]+?)=", parser.format_help()))
        longSwitches = set(re.findall(r"\-\-([^= ]+?)\s", parser.format_help()))

        for i in xrange(len(argv)):
            # Reference: https://en.wiktionary.org/wiki/-
            argv[i] = re.sub(u"\\A(\u2010|\u2013|\u2212|\u2014|\u4e00|\u1680|\uFE63|\uFF0D)+", lambda match: '-' * len(match.group(0)), argv[i])

            # Reference: https://unicode-table.com/en/sets/quotation-marks/
            argv[i] = argv[i].strip(u"\u00AB\u2039\u00BB\u203A\u201E\u201C\u201F\u201D\u2019\u275D\u275E\u276E\u276F\u2E42\u301D\u301E\u301F\uFF02\u201A\u2018\u201B\u275B\u275C")

            if argv[i] == "-hh":
                argv[i] = "-h"
            elif i == 1 and re.search(r"\A(http|www\.|\w[\w.-]+\.\w{2,})", argv[i]) is not None:
                argv[i] = "--url=%s" % argv[i]
            elif len(argv[i]) > 1 and all(ord(_) in xrange(0x2018, 0x2020) for _ in ((argv[i].split('=', 1)[-1].strip() or ' ')[0], argv[i][-1])):
                dataToStdout("[!] 从网上复制粘贴非法（非控制台）引号字符是不允许的 (%s)\n" % argv[i])
                raise SystemExit
            elif len(argv[i]) > 1 and u"\uff0c" in argv[i].split('=', 1)[-1]:
                dataToStdout("[!] 从网上复制粘贴非法（非控制台）逗号字符是不允许的 (%s)\n" % argv[i])
                raise SystemExit
            elif re.search(r"\A-\w=.+", argv[i]):
                dataToStdout("[!] 检测到可能写错的（非法 '='）短选项 ('%s')\n" % argv[i])
                raise SystemExit
            elif re.search(r"\A-\w{3,}", argv[i]):
                if argv[i].strip('-').split('=')[0] in (longOptions | longSwitches):
                    argv[i] = "-%s" % argv[i]
            elif argv[i] in IGNORED_OPTIONS:
                argv[i] = ""
            elif argv[i] in DEPRECATED_OPTIONS:
                argv[i] = ""
            elif argv[i] in ("-s", "--silent"):
                if i + 1 < len(argv) and argv[i + 1].startswith('-') or i + 1 == len(argv):
                    argv[i] = ""
                    conf.verbose = 0
            elif argv[i].startswith("--data-raw"):
                argv[i] = argv[i].replace("--data-raw", "--data", 1)
            elif argv[i].startswith("--auth-creds"):
                argv[i] = argv[i].replace("--auth-creds", "--auth-cred", 1)
            elif argv[i].startswith("--drop-cookie"):
                argv[i] = argv[i].replace("--drop-cookie", "--drop-set-cookie", 1)
            elif re.search(r"\A--tamper[^=\s]", argv[i]):
                argv[i] = ""
            elif re.search(r"\A(--(tamper|ignore-code|skip))(?!-)", argv[i]):
                key = re.search(r"\-?\-(\w+)\b", argv[i]).group(1)
                index = auxIndexes.get(key, None)
                if index is None:
                    index = i if '=' in argv[i] else (i + 1 if i + 1 < len(argv) and not argv[i + 1].startswith('-') else None)
                    auxIndexes[key] = index
                else:
                    delimiter = ','
                    argv[index] = "%s%s%s" % (argv[index], delimiter, argv[i].split('=')[1] if '=' in argv[i] else (argv[i + 1] if i + 1 < len(argv) and not argv[i + 1].startswith('-') else ""))
                    argv[i] = ""
            elif argv[i] in ("-H", "--header") or any(argv[i].startswith("%s=" % _) for _ in ("-H", "--header")):
                if '=' in argv[i]:
                    extraHeaders.append(argv[i].split('=', 1)[1])
                elif i + 1 < len(argv):
                    extraHeaders.append(argv[i + 1])
            elif argv[i] == "--deps":
                argv[i] = "--dependencies"
            elif argv[i] == "--disable-colouring":
                argv[i] = "--disable-coloring"
            elif argv[i] == "-r":
                for j in xrange(i + 2, len(argv)):
                    value = argv[j]
                    if os.path.isfile(value):
                        argv[i + 1] += ",%s" % value
                        argv[j] = ''
                    else:
                        break
            elif re.match(r"\A\d+!\Z", argv[i]) and argv[max(0, i - 1)] == "--threads" or re.match(r"\A--threads.+\d+!\Z", argv[i]):
                argv[i] = argv[i][:-1]
                conf.skipThreadCheck = True
            elif argv[i] == "--version":
                print(VERSION_STRING.split('/')[-1])
                raise SystemExit
            elif argv[i] in ("-h", "--help"):
                advancedHelp = False
                for group in get_groups(parser)[:]:
                    found = False
                    for option in get_actions(group):
                        if option.dest not in BASIC_HELP_ITEMS:
                            option.help = SUPPRESS
                        else:
                            found = True
                    if not found:
                        get_groups(parser).remove(group)
            elif '=' in argv[i] and not argv[i].startswith('-') and argv[i].split('=')[0] in longOptions and re.search(r"\A-{1,2}\w", argv[i - 1]) is None:
                dataToStdout("[!] 检测到使用了不带起始连字符的长选项 ('%s')\n" % argv[i])
                raise SystemExit

        for verbosity in (_ for _ in argv if re.search(r"\A\-v+\Z", _)):
            try:
                if argv.index(verbosity) == len(argv) - 1 or not argv[argv.index(verbosity) + 1].isdigit():
                    conf.verbose = verbosity.count('v')
                    del argv[argv.index(verbosity)]
            except (IndexError, ValueError):
                pass

        try:
            (args, _) = parser.parse_known_args(argv) if hasattr(parser, "parse_known_args") else parser.parse_args(argv)
        except UnicodeEncodeError as ex:
            dataToStdout("\n[!] %s\n" % getUnicode(ex.object.encode("unicode-escape")))
            raise SystemExit
        except SystemExit:
            if "-h" in argv and not advancedHelp:
                dataToStdout("\n[!] 使用 '-hh' 查看完整选项列表\n")
            raise

        if extraHeaders:
            if not args.headers:
                args.headers = ""
            delimiter = "\\n" if "\\n" in args.headers else "\n"
            args.headers += delimiter + delimiter.join(extraHeaders)

        # Expand given mnemonic options (e.g. -z "ign,flu,bat")
        for i in xrange(len(argv) - 1):
            if argv[i] == "-z":
                expandMnemonics(argv[i + 1], parser, args)

        if args.dummy:
            args.url = args.url or DUMMY_URL

        if hasattr(sys.stdin, "fileno") and not any((os.isatty(sys.stdin.fileno()), args.api, args.ignoreStdin, "GITHUB_ACTIONS" in os.environ)):
            args.stdinPipe = iter(sys.stdin.readline, None)
        else:
            args.stdinPipe = None

        if not any((args.direct, args.url, args.logFile, args.bulkFile, args.googleDork, args.configFile, args.requestFile, args.updateAll, args.smokeTest, args.vulnTest, args.wizard, args.dependencies, args.purge, args.listTampers, args.hashFile, args.stdinPipe)):
            errMsg = "缺少必需的选项 (-d, -u, -l, -m, -r, -g, -c, --wizard, --shell, --update, --purge, --list-tampers 或 --dependencies)。 "
            errMsg += "使用 -h 查看基本帮助，-hh 查看高级帮助\n"
            parser.error(errMsg)

        return args

    except (ArgumentError, TypeError) as ex:
        parser.error(ex)

    except SystemExit:
        # Protection against Windows dummy double clicking
        if IS_WIN and "--non-interactive" not in sys.argv:
            dataToStdout("\n按回车键继续...")
            _input()
        raise

    debugMsg = "正在解析命令行"
    logger.debug(debugMsg)
