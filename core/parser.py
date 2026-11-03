import ipaddress
import re
from datetime import datetime


class LogParser:
    """Парсер access-логов (Apache, Nginx Combined, X-Forwarded-For, Extended)."""

    # 1. Nginx с заголовком X-Forwarded-For (и опциональным request_time в конце)
    # $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_x_forwarded_for" [request_time]
    NGINX_XFF_PATTERN = (
        'nginx_xff',
        re.compile(
            r'(\S+) '        # IP (remote_addr)
            r'(\S+) '        # ident / "-"
            r'(\S+) '        # remote user
            r'\[([^\]]+)\] ' # timestamp
            r'"([^"]+)" '    # request line
            r'(\d{3}) '      # status
            r'(\S+) '        # size
            r'"([^"]*)" '    # referer
            r'"([^"]*)" '    # user-agent
            r'"([^"]*)"'     # x_forwarded_for
            r'(?:\s+([\d.]+))?'  # optional request_time
        )
    )

    # 2. Nginx с временем обработки в конце ($request_time)
    # $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" request_time
    NGINX_RT_PATTERN = (
        'nginx_rt',
        re.compile(
            r'(\S+) '        # IP (remote_addr)
            r'(\S+) '        # ident / "-"
            r'(\S+) '        # remote user
            r'\[([^\]]+)\] ' # timestamp
            r'"([^"]+)" '    # request line
            r'(\d{3}) '      # status
            r'(\S+) '        # size
            r'"([^"]*)" '    # referer
            r'"([^"]*)"\s+'  # user-agent
            r'([\d.]+)'      # request_time
        )
    )

    # 3. Расширенный формат: IP - - [timestamp timezone - processing_time] status "request" size "referer" "user-agent" "-"
    EXTENDED_PATTERN = (
        'extended',
        re.compile(
            r'(\S+) '        # IP
            r'(\S+) '        # ident / "-"
            r'(\S+) '        # remote user
            r'\[([^\]]+)\] ' # timestamp with timezone and processing time
            r'(\d{3}) '      # status
            r'"([^"]+)" '    # request line
            r'(\S+) '        # size
            r'"([^"]*)" '    # referer
            r'"([^"]*)" '    # user-agent
            r'"([^"]*)"'     # extra field (обычно "-")
        )
    )

    # 4. Nginx combined
    NGINX_PATTERN = (
        'nginx',
        re.compile(
            r'(\S+) '        # IP (remote_addr)
            r'(\S+) '        # ident / "-"
            r'(\S+) '        # remote user
            r'\[([^\]]+)\] ' # timestamp
            r'"([^"]+)" '    # request line
            r'(\d{3}) '      # status
            r'(\S+) '        # size
            r'"([^"]*)" '    # referer
            r'"([^"]*)"'     # user-agent
        )
    )

    # 5. Apache Combined Log Format
    APACHE_PATTERN = (
        'apache',
        re.compile(
            r'(\S+) '  # hostname
            r'(\S+) '  # IP
            r'(\S+) '  # remote user
            r'(\S+) '  # auth user
            r'\[([^\]]+)\] '  # timestamp
            r'"(\S+) '  # method
            r'([^"]+) '  # URL
            r'([^"]+)" '  # protocol
            r'(\d+) '  # status
            r'(\S+) '  # size
            r'"([^"]*)" '  # referer
            r'"([^"]*)"'  # user-agent
        )
    )

    PATTERNS = [NGINX_XFF_PATTERN, NGINX_RT_PATTERN, EXTENDED_PATTERN, NGINX_PATTERN, APACHE_PATTERN]

    @staticmethod
    def _clean_ip(ip_str):
        """Убирает порт из IP (например, 1.2.3.4:5678) если это не IPv6."""
        if not ip_str or ip_str == '-':
            return '-'
        # IPv4:port
        if ':' in ip_str and not ip_str.startswith('['):
            parts = ip_str.split(':')
            if len(parts) == 2 and parts[1].isdigit():
                return parts[0]
        return ip_str

    @staticmethod
    def _extract_client_ip(remote_ip, xff_str=None):
        """Извлекает реальный IP клиента с учётом проксирования (X-Forwarded-For)."""
        clean_ip = LogParser._clean_ip(remote_ip)
        if not xff_str or xff_str in ('-', ''):
            return clean_ip

        # X-Forwarded-For может быть: "client_ip, proxy1, proxy2"
        candidates = [LogParser._clean_ip(part.strip()) for part in xff_str.split(',') if part.strip() and part.strip() != '-']
        if not candidates:
            return clean_ip

        # Если remote_ip является приватным/локальным, ищем первый публичный IP в цепочке XFF
        is_private = False
        try:
            addr = ipaddress.ip_address(clean_ip)
            is_private = addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local
        except ValueError:
            pass

        if is_private:
            for cand in candidates:
                try:
                    c_addr = ipaddress.ip_address(cand)
                    if not (c_addr.is_private or c_addr.is_loopback or c_addr.is_reserved or c_addr.is_link_local):
                        return cand
                except ValueError:
                    continue
            # Если все в XFF приватные, возвращаем первый
            return candidates[0]

        return clean_ip

    @staticmethod
    def _normalize_timestamp(dt_obj):
        """Приводит datetime к единому виду без tzinfo для сравнения."""
        if not dt_obj:
            return None
        if dt_obj.tzinfo is not None:
            return dt_obj.replace(tzinfo=None)
        return dt_obj

    @staticmethod
    def _parse_timestamp(timestamp_str):
        try:
            return LogParser._normalize_timestamp(
                datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
            )
        except Exception:
            try:
                return LogParser._normalize_timestamp(
                    datetime.strptime(timestamp_str.split()[0], '%d/%b/%Y:%H:%M:%S')
                )
            except Exception:
                return None

    @staticmethod
    def _parse_extended_timestamp(timestamp_str):
        """Парсит расширенный формат timestamp с временем обработки."""
        try:
            match = re.search(r'(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})\s+([+-]\d{4})', timestamp_str)
            if match:
                date_time_str = match.group(1)
                timezone_str = match.group(2)
                full_str = f"{date_time_str} {timezone_str}"
                return LogParser._normalize_timestamp(
                    datetime.strptime(full_str, '%d/%b/%Y:%H:%M:%S %z')
                )
        except Exception:
            pass

        try:
            match = re.search(r'(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})', timestamp_str)
            if match:
                date_time_str = match.group(1)
                return LogParser._normalize_timestamp(
                    datetime.strptime(date_time_str, '%d/%b/%Y:%H:%M:%S')
                )
        except Exception:
            pass

        return None

    @staticmethod
    def _split_request(request_str):
        method = url = protocol = '-'
        parts = request_str.split()
        if len(parts) >= 1:
            method = parts[0]
        if len(parts) >= 2:
            url = parts[1]
        if len(parts) >= 3:
            protocol = parts[2]
        return method, url, protocol

    @staticmethod
    def parse_line(line):
        """Парсит одну строку лога (Apache, Nginx combined, X-Forwarded-For или расширенный формат)."""
        for fmt, pattern in LogParser.PATTERNS:
            match = pattern.match(line)
            if not match:
                continue
            try:
                request_time = None
                xff = None

                if fmt == 'nginx_xff':
                    ip, ident, remote_user, timestamp_str, request_str, status, size, referer, user_agent, xff, rt = match.groups()
                    hostname = ident
                    auth_user = '-'
                    method, url, protocol = LogParser._split_request(request_str)
                    timestamp = LogParser._parse_timestamp(timestamp_str)
                    ip = LogParser._extract_client_ip(ip, xff)
                    if rt:
                        try:
                            request_time = float(rt)
                        except ValueError:
                            pass

                elif fmt == 'nginx_rt':
                    ip, ident, remote_user, timestamp_str, request_str, status, size, referer, user_agent, rt = match.groups()
                    hostname = ident
                    auth_user = '-'
                    method, url, protocol = LogParser._split_request(request_str)
                    timestamp = LogParser._parse_timestamp(timestamp_str)
                    ip = LogParser._clean_ip(ip)
                    if rt:
                        try:
                            request_time = float(rt)
                        except ValueError:
                            pass

                elif fmt == 'extended':
                    ip, ident, remote_user, timestamp_str, status, request_str, size, referer, user_agent, extra = match.groups()
                    hostname = ident
                    auth_user = '-'
                    method, url, protocol = LogParser._split_request(request_str)
                    timestamp = LogParser._parse_extended_timestamp(timestamp_str)
                    ip = LogParser._clean_ip(ip)

                elif fmt == 'apache':
                    hostname, ip, remote_user, auth_user, timestamp_str, method, url, protocol, status, size, referer, user_agent = match.groups()
                    timestamp = LogParser._parse_timestamp(timestamp_str)
                    ip = LogParser._clean_ip(ip)

                else:  # nginx standard combined
                    ip, ident, remote_user, timestamp_str, request_str, status, size, referer, user_agent = match.groups()
                    hostname = ident
                    auth_user = '-'
                    method, url, protocol = LogParser._split_request(request_str)
                    timestamp = LogParser._parse_timestamp(timestamp_str)
                    ip = LogParser._clean_ip(ip)

                if not timestamp:
                    continue

                entry = {
                    'ip': ip,
                    'timestamp': timestamp,
                    'method': method,
                    'url': url,
                    'status': int(status),
                    'size': size if size != '-' else '0',
                    'referer': referer,
                    'user_agent': user_agent,
                }
                if request_time is not None:
                    entry['request_time'] = request_time
                if xff:
                    entry['x_forwarded_for'] = xff

                return entry
            except Exception:
                continue
        return None
