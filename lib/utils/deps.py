#!/usr/bin/env python

"""
Copyright (c) 2006-2025 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from lib.core.data import logger
from lib.core.dicts import DBMS_DICT
from lib.core.enums import DBMS
from lib.core.settings import IS_WIN

def checkDependencies():
    missing_libraries = set()

    for dbmsName, data in DBMS_DICT.items():
        if data[1] is None:
            continue

        try:
            if dbmsName in (DBMS.MSSQL, DBMS.SYBASE):
                __import__("_mssql")

                pymssql = __import__("pymssql")
                if not hasattr(pymssql, "__version__") or pymssql.__version__ < "1.0.2":
                    warnMsg = "第三方库 '%s' 必须 " % data[1]
                    warnMsg += "版本 >= 1.0.2 才能正常工作。 "
                    warnMsg += "从 '%s' 下载" % data[2]
                    logger.warning(warnMsg)
            elif dbmsName == DBMS.MYSQL:
                __import__("pymysql")
            elif dbmsName in (DBMS.PGSQL, DBMS.CRATEDB):
                __import__("psycopg2")
            elif dbmsName == DBMS.ORACLE:
                __import__("cx_Oracle")
            elif dbmsName == DBMS.SQLITE:
                __import__("sqlite3")
            elif dbmsName == DBMS.ACCESS:
                __import__("pyodbc")
            elif dbmsName == DBMS.FIREBIRD:
                __import__("kinterbasdb")
            elif dbmsName == DBMS.DB2:
                __import__("ibm_db_dbi")
            elif dbmsName in (DBMS.HSQLDB, DBMS.CACHE):
                __import__("jaydebeapi")
                __import__("jpype")
            elif dbmsName == DBMS.INFORMIX:
                __import__("ibm_db_dbi")
            elif dbmsName == DBMS.MONETDB:
                __import__("pymonetdb")
            elif dbmsName == DBMS.DERBY:
                __import__("drda")
            elif dbmsName == DBMS.VERTICA:
                __import__("vertica_python")
            elif dbmsName == DBMS.PRESTO:
                __import__("prestodb")
            elif dbmsName == DBMS.MIMERSQL:
                __import__("mimerpy")
            elif dbmsName == DBMS.CUBRID:
                __import__("CUBRIDdb")
            elif dbmsName == DBMS.CLICKHOUSE:
                __import__("clickhouse_connect")
        except:
            warnMsg = "sqlmap 需要第三方库 '%s' " % data[1]
            warnMsg += "以便直接连接到 DBMS "
            warnMsg += "'%s'。可从 '%s' 下载" % (dbmsName, data[2])
            logger.warning(warnMsg)
            missing_libraries.add(data[1])

            continue

        debugMsg = "找到第三方库 '%s'" % data[1]
        logger.debug(debugMsg)

    try:
        __import__("impacket")
        debugMsg = "找到第三方库 'python-impacket'"
        logger.debug(debugMsg)
    except ImportError:
        warnMsg = "sqlmap 需要第三方库 'python-impacket' 用于 "
        warnMsg += "带外接管功能。下载地址 "
        warnMsg += "'https://github.com/coresecurity/impacket'"
        logger.warning(warnMsg)
        missing_libraries.add('python-impacket')

    try:
        __import__("ntlm")
        debugMsg = "找到第三方库 'python-ntlm'"
        logger.debug(debugMsg)
    except ImportError:
        warnMsg = "sqlmap 需要第三方库 'python-ntlm' "
        warnMsg += "如果你打算攻击 NTLM 后面的 Web 应用 "
        warnMsg += "认证。从 'https://github.com/mullender/python-ntlm' 下载"
        logger.warning(warnMsg)
        missing_libraries.add('python-ntlm')

    try:
        __import__("httpx")
        debugMsg = "找到第三方库 'httpx[http2]'"
        logger.debug(debugMsg)
    except ImportError:
        warnMsg = "sqlmap 需要第三方库 'httpx[http2]' "
        warnMsg += "如果你打算使用 HTTP 版本 2 "
        logger.warning(warnMsg)
        missing_libraries.add('httpx[http2]')

    try:
        __import__("websocket._abnf")
        debugMsg = "找到 'websocket-client' 库"
        logger.debug(debugMsg)
    except ImportError:
        warnMsg = "sqlmap 需要第三方库 'websocket-client' "
        warnMsg += "如果你打算攻击使用 WebSocket 的 Web 应用。 "
        warnMsg += "从 'https://pypi.python.org/pypi/websocket-client/' 下载"
        logger.warning(warnMsg)
        missing_libraries.add('websocket-client')

    try:
        __import__("tkinter")
        debugMsg = "找到 'tkinter' 库"
        logger.debug(debugMsg)
    except ImportError:
        warnMsg = "sqlmap 需要 'tkinter' 库 "
        warnMsg += "如果你打算运行图形界面 "
        logger.warning(warnMsg)
        missing_libraries.add('tkinter')

    try:
        __import__("tkinter.ttk")
        debugMsg = "找到 'tkinter.ttk' 库"
        logger.debug(debugMsg)
    except ImportError:
        warnMsg = "sqlmap 需要 'tkinter.ttk' 库 "
        warnMsg += "如果你打算运行图形界面 "
        logger.warning(warnMsg)
        missing_libraries.add('tkinter.ttk')

    if IS_WIN:
        try:
            __import__("pyreadline")
            debugMsg = "找到第三方库 'python-pyreadline'"
            logger.debug(debugMsg)
        except ImportError:
            warnMsg = "sqlmap 需要第三方库 'pyreadline' 来 "
            warnMsg += "能够利用 sqlmap 的 TAB "
            warnMsg += "SQL 中的补全和历史支持功能 "
            warnMsg += "shell 和操作系统 shell。下载地址 "
            warnMsg += "'https://pypi.org/project/pyreadline/'"
            logger.warning(warnMsg)
            missing_libraries.add('python-pyreadline')

    if len(missing_libraries) == 0:
        infoMsg = "所有依赖均已安装"
        logger.info(infoMsg)
