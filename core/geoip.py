import ipaddress
import sqlite3
import time
from pathlib import Path

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    import maxminddb
    HAS_MAXMINDDB = True
except ImportError:
    HAS_MAXMINDDB = False


class GeoIPAnalyzer:
    """Анализатор геолокации и информации об IP с дисковым SQLite-кэшем и поддержкой GeoLite2."""

    def __init__(self, use_api=True, verbose=False, cache_db_path=None, mmdb_path=None):
        self.use_api = use_api and HAS_REQUESTS
        self.cache = {}  # In-memory кэш сессии
        self.api_delay = 0.2  # Задержка между запросами к API (секунды)
        self.last_request_time = 0
        self.verbose = verbose
        self.error_count = 0
        self.success_count = 0
        self.db_hits = 0

        # Настройка дискового SQLite-кэша
        self.cache_db_path = Path(cache_db_path) if cache_db_path else None
        self._db_conn = None
        if self.cache_db_path:
            self._init_db()

        # Настройка локальной базы MaxMind GeoLite2 (.mmdb)
        self.mmdb_path = self._resolve_mmdb_path(mmdb_path)
        self.mmdb_reader = None
        if self.mmdb_path and HAS_MAXMINDDB:
            try:
                self.mmdb_reader = maxminddb.open_database(str(self.mmdb_path))
                if self.verbose:
                    print(f"Подключена локальная база GeoIP: {self.mmdb_path}")
            except Exception as e:
                if self.verbose:
                    print(f"Не удалось открыть базу {self.mmdb_path}: {e}")

    def _resolve_mmdb_path(self, mmdb_path):
        if mmdb_path and Path(mmdb_path).exists():
            return Path(mmdb_path)
        # Автопоиск в стандартных местах
        candidates = [
            Path("GeoLite2-City.mmdb"),
            Path("geoip/GeoLite2-City.mmdb"),
            Path("/usr/share/GeoIP/GeoLite2-City.mmdb"),
            Path("/var/lib/GeoIP/GeoLite2-City.mmdb"),
        ]
        for c in candidates:
            if c.exists():
                return c
        return None

    def _init_db(self):
        try:
            self.cache_db_path.parent.mkdir(parents=True, exist_ok=True)
            self._db_conn = sqlite3.connect(str(self.cache_db_path), timeout=30)
            self._db_conn.execute("PRAGMA journal_mode=WAL")
            self._db_conn.execute("PRAGMA synchronous=NORMAL")
            self._db_conn.execute("""
                CREATE TABLE IF NOT EXISTS geoip_cache (
                    ip TEXT PRIMARY KEY,
                    country TEXT,
                    country_code TEXT,
                    city TEXT,
                    isp TEXT,
                    org TEXT,
                    ip_type TEXT,
                    is_datacenter INTEGER,
                    updated_at TEXT
                )
            """)
            self._db_conn.commit()
        except Exception as e:
            if self.verbose:
                print(f"Предупреждение: не удалось инициализировать SQLite-кэш GeoIP: {e}")
            self._db_conn = None

    def _get_from_db(self, ip):
        if not self._db_conn:
            return None
        try:
            cursor = self._db_conn.execute(
                "SELECT country, country_code, city, isp, org, ip_type, is_datacenter FROM geoip_cache WHERE ip = ?",
                (ip,)
            )
            row = cursor.fetchone()
            if row:
                return {
                    'country': row[0] or 'Unknown',
                    'country_code': row[1] or 'XX',
                    'city': row[2] or 'Unknown',
                    'isp': row[3] or 'Unknown',
                    'org': row[4] or 'Unknown',
                    'ip_type': row[5] or 'Unknown',
                    'is_datacenter': bool(row[6]),
                }
        except Exception:
            pass
        return None

    def _save_to_db(self, ip, info):
        if not self._db_conn or not info:
            return
        try:
            self._db_conn.execute("""
                INSERT OR REPLACE INTO geoip_cache
                (ip, country, country_code, city, isp, org, ip_type, is_datacenter, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
            """, (
                ip,
                info.get('country', 'Unknown'),
                info.get('country_code', 'XX'),
                info.get('city', 'Unknown'),
                info.get('isp', 'Unknown'),
                info.get('org', 'Unknown'),
                info.get('ip_type', 'Unknown'),
                1 if info.get('is_datacenter') else 0
            ))
            self._db_conn.commit()
        except Exception:
            pass

    def get_ip_info(self, ip):
        """Получает информацию об IP: страна, город, провайдер, тип."""
        if not ip or ip == '-':
            return self._unknown_info()

        # 1. In-memory кэш
        if ip in self.cache:
            return self.cache[ip]

        # 2. Проверка на локальные/приватные IP
        if self._is_private_ip(ip):
            ip_info = {
                'country': 'Local',
                'country_code': 'LOC',
                'city': 'Local Network',
                'isp': 'Local',
                'org': 'Local',
                'ip_type': 'Private',
                'is_datacenter': False
            }
            self.cache[ip] = ip_info
            return ip_info

        # 3. Дисковый SQLite-кэш
        cached_db_info = self._get_from_db(ip)
        if cached_db_info and cached_db_info.get('country') != 'Unknown':
            self.cache[ip] = cached_db_info
            self.db_hits += 1
            self.success_count += 1
            return cached_db_info

        # 4. Локальная база MaxMind GeoLite2 (.mmdb)
        if self.mmdb_reader:
            mm_info = self._try_mmdb(ip)
            if mm_info and mm_info.get('country') != 'Unknown':
                self._save_to_db(ip, mm_info)
                self.cache[ip] = mm_info
                self.success_count += 1
                return mm_info

        # 5. Если API отключен
        if not self.use_api:
            if self.verbose:
                print(f"Геолокация отключена для IP {ip}")
            return self._unknown_info()

        # 6. Задержка для rate-limit внешнего API
        current_time = time.time()
        if current_time - self.last_request_time < self.api_delay:
            time.sleep(self.api_delay - (current_time - self.last_request_time))

        # 7. Пробуем ip-api.com
        ip_info = self._try_ip_api_com(ip)
        if ip_info and ip_info.get('country') != 'Unknown':
            self._save_to_db(ip, ip_info)
            self.cache[ip] = ip_info
            self.success_count += 1
            return ip_info

        # 8. Альтернативный API (ipapi.co)
        ip_info = self._try_alternative_api(ip)
        if ip_info and ip_info.get('country') != 'Unknown':
            self._save_to_db(ip, ip_info)
            self.cache[ip] = ip_info
            self.success_count += 1
            return ip_info

        # 9. Fallback
        self.error_count += 1
        if self.verbose and self.error_count <= 5:
            print(f"Не удалось получить геолокацию для IP {ip}")

        unknown = self._unknown_info()
        self.cache[ip] = unknown
        return unknown

    def _unknown_info(self):
        return {
            'country': 'Unknown',
            'country_code': 'XX',
            'city': 'Unknown',
            'isp': 'Unknown',
            'org': 'Unknown',
            'ip_type': 'Unknown',
            'is_datacenter': False
        }

    def _try_mmdb(self, ip):
        """Чтение информации из локальной базы MaxMind GeoLite2."""
        try:
            record = self.mmdb_reader.get(ip)
            if not record:
                return None
            country_dict = record.get('country', {}) or record.get('registered_country', {})
            names = country_dict.get('names', {})
            country_name = names.get('ru') or names.get('en') or 'Unknown'
            country_code = country_dict.get('iso_code', 'XX')
            city_names = record.get('city', {}).get('names', {})
            city_name = city_names.get('ru') or city_names.get('en') or 'Unknown'
            traits = record.get('traits', {})
            isp = traits.get('isp') or traits.get('organization') or 'Unknown'
            org = traits.get('organization') or isp

            return {
                'country': country_name,
                'country_code': country_code,
                'city': city_name,
                'isp': isp,
                'org': org,
                'ip_type': self._determine_ip_type(isp, org),
                'is_datacenter': self._is_datacenter(isp, org) or bool(traits.get('is_hosting_provider'))
            }
        except Exception:
            return None

    def _try_ip_api_com(self, ip):
        """Пробует получить информацию через ip-api.com"""
        max_retries = 2
        for attempt in range(max_retries):
            try:
                response = requests.get(
                    f'http://ip-api.com/json/{ip}',
                    timeout=10,
                    params={'fields': 'status,message,country,countryCode,city,isp,org,as,query'}
                )
                if response.status_code == 200:
                    data = response.json()
                    if data.get('status') == 'success':
                        self.last_request_time = time.time()
                        return {
                            'country': data.get('country', 'Unknown'),
                            'country_code': data.get('countryCode', 'XX'),
                            'city': data.get('city', 'Unknown'),
                            'isp': data.get('isp', 'Unknown'),
                            'org': data.get('org', 'Unknown'),
                            'ip_type': self._determine_ip_type(data.get('isp', ''), data.get('org', '')),
                            'is_datacenter': self._is_datacenter(data.get('isp', ''), data.get('org', ''))
                        }
                    else:
                        message = data.get('message', 'Unknown error')
                        if 'rate limit' in message.lower() or '429' in str(response.status_code):
                            if attempt < max_retries - 1:
                                wait_time = (attempt + 1) * 2
                                if self.verbose:
                                    print(f"Rate limit для {ip}, ждем {wait_time} сек...")
                                time.sleep(wait_time)
                                continue
                            elif self.verbose:
                                print(f"ip-api.com rate limit для {ip} после {max_retries} попыток")
                        elif self.verbose:
                            print(f"ip-api.com ошибка для {ip}: {message}")
                elif response.status_code == 429:
                    if attempt < max_retries - 1:
                        wait_time = (attempt + 1) * 2
                        if self.verbose:
                            print(f"HTTP 429 для {ip}, ждем {wait_time} сек...")
                        time.sleep(wait_time)
                        continue
            except requests.exceptions.Timeout:
                if attempt < max_retries - 1:
                    time.sleep(1)
                    continue
            except requests.exceptions.RequestException:
                if attempt < max_retries - 1:
                    time.sleep(1)
                    continue
            except Exception:
                break
        return None

    def _try_alternative_api(self, ip):
        """Пробует альтернативный API (ipapi.co)"""
        try:
            response = requests.get(
                f'https://ipapi.co/{ip}/json/',
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()
                if 'error' not in data:
                    return {
                        'country': data.get('country_name', 'Unknown'),
                        'country_code': data.get('country_code', 'XX'),
                        'city': data.get('city', 'Unknown'),
                        'isp': data.get('org', 'Unknown'),
                        'org': data.get('org', 'Unknown'),
                        'ip_type': self._determine_ip_type(data.get('org', ''), ''),
                        'is_datacenter': self._is_datacenter(data.get('org', ''), '')
                    }
        except Exception:
            pass
        return None

    def _is_private_ip(self, ip):
        """Проверяет, является ли IP приватным, loopback или зарезервированным."""
        clean_ip = ip.split(':')[0] if ':' in ip and '.' in ip else ip
        try:
            addr = ipaddress.ip_address(clean_ip)
            return addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local
        except ValueError:
            return False

    def _is_datacenter(self, isp, org):
        """Определяет, является ли IP датацентром/хостингом/облаком."""
        datacenter_keywords = [
            'datacenter', 'data center', 'hosting', 'server', 'cloud',
            'amazon', 'aws', 'google cloud', 'azure', 'digitalocean',
            'linode', 'vultr', 'ovh', 'hetzner', 'online.net',
            'leaseweb', 'server', 'vps', 'dedicated', 'colo', 'fastly',
            'cloudflare', 'akamai', 'alibaba', 'tencent', 'oracle cloud'
        ]
        combined = f"{isp} {org}".lower()
        return any(keyword in combined for keyword in datacenter_keywords)

    def _determine_ip_type(self, isp, org):
        """Определяет тип IP: Datacenter, Mobile, Residential или Unknown."""
        combined = f"{isp} {org}".lower()
        if self._is_datacenter(isp, org):
            return 'Datacenter'
        if any(keyword in combined for keyword in ['mobile', 'cellular', '3g', '4g', '5g', 'lte', 'megafon', 'mts', 'beeline', 'tele2']):
            return 'Mobile'
        if any(keyword in combined for keyword in ['residential', 'home', 'broadband', 'dsl', 'cable', 'fiber', 'rostelecom', 'er-telecom']):
            return 'Residential'
        return 'Unknown'
