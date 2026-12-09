import unittest
from datetime import datetime, timedelta

from core.analyzer import DirectTrafficAnalyzer
from core.user_agent import UserAgentAnalyzer


class DirectSessionAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = DirectTrafficAnalyzer.__new__(DirectTrafficAnalyzer)
        self.analyzer.ua_analyzer = UserAgentAnalyzer()
        self.analyzer.bounce_session_keys = set()
        self.analyzer.use_geoip = False
        self.analyzer.geo_analyzer = None

    @staticmethod
    def entry(ip, timestamp, url='/', status=200, method='GET', referer='-', user_agent=None):
        return {
            'ip': ip,
            'timestamp': timestamp,
            'method': method,
            'url': url,
            'status': status,
            'size': '100',
            'referer': referer,
            'user_agent': user_agent or 'Mozilla/5.0 Chrome/140.0.0.0 Safari/537.36',
        }

    def test_direct_filter_excludes_technical_and_bot_requests(self):
        now = datetime(2026, 10, 27, 12, 0, 0)
        self.assertTrue(self.analyzer._is_direct_entry(self.entry('203.0.113.10', now)))
        self.assertFalse(self.analyzer._is_direct_entry(
            self.entry('203.0.113.10', now, url='/xmlrpc.php', method='POST')
        ))
        self.assertFalse(self.analyzer._is_direct_entry(
            self.entry('203.0.113.10', now, user_agent='facebookexternalhit/1.1')
        ))
        self.assertFalse(self.analyzer._is_direct_entry(
            self.entry('203.0.113.10', now, url='/assets/app.js')
        ))

    def test_bounce_rate_uses_sessions_and_reports_missing_ip(self):
        now = datetime(2026, 10, 27, 12, 0, 0)
        self.analyzer.entries = [
            self.entry('203.0.113.10', now, url='/'),
            self.entry('203.0.113.10', now + timedelta(minutes=5), url='/catalog/'),
            self.entry('203.0.113.20', now + timedelta(minutes=1), url='/contact/'),
            self.entry('-', now + timedelta(minutes=2), url='/about/'),
        ]
        self.analyzer.identify_direct_traffic()
        result = self.analyzer.analyze_bounce_rate()

        self.assertEqual(result['total_direct_hits'], 4)
        self.assertEqual(result['direct_sessions'], 2)
        self.assertEqual(result['bounce_sessions'], 1)
        self.assertEqual(result['bounce_rate'], 50.0)
        self.assertEqual(result['invalid_ip_hits'], 1)
        self.assertFalse(result['session_metrics_reliable'])
        self.assertFalse(result['bounce_rate_available'])

    def test_session_timeout_splits_visits(self):
        now = datetime(2026, 10, 27, 12, 0, 0)
        entries = [
            self.entry('203.0.113.10', now),
            self.entry('203.0.113.10', now + timedelta(minutes=31)),
        ]
        sessions, unattributed = self.analyzer._build_sessions(entries)
        self.assertEqual(len(sessions), 2)
        self.assertEqual(unattributed, [])

    def test_suspicious_requests_do_not_depend_on_bounce_or_ip(self):
        now = datetime(2026, 10, 27, 12, 0, 0)
        self.analyzer.entries = [
            self.entry('-', now + timedelta(seconds=i), url='/xmlrpc.php', method='POST',
                       user_agent='Mozilla/5.0 Chrome/89.0.0.0 Safari/537.36')
            for i in range(12)
        ] + [self.entry('-', now + timedelta(minutes=1), url='/catalog/')]
        bounce = self.analyzer.analyze_bounce_rate()
        suspicious = self.analyzer.find_suspicious_patterns(bounce)

        self.assertEqual(suspicious['suspicious_request_count'], 12)
        self.assertEqual(suspicious['suspicious_requests_without_valid_ip'], 12)
        self.assertFalse(suspicious['ip_attribution_available'])
        self.assertEqual(suspicious['suspicious_ips'], [])
        self.assertEqual(suspicious['attack_categories'][0]['category'], 'wordpress scan')
        self.assertEqual(suspicious['attack_categories'][0]['count'], 12)
        self.assertTrue(suspicious['suspicious_user_agents'])

    def test_normal_content_request_is_not_suspicious(self):
        now = datetime(2026, 10, 27, 12, 0, 0)
        self.analyzer.entries = [self.entry('203.0.113.10', now, url='/catalog/')]
        suspicious = self.analyzer.find_suspicious_patterns({'bounce_session_keys': set()})
        self.assertEqual(suspicious['suspicious_request_count'], 0)

    def test_wordpress_self_cron_is_not_reported_as_attack(self):
        now = datetime(2026, 10, 27, 12, 0, 0)
        self.analyzer.entries = [self.entry(
            '-', now, url='/wp-cron.php', method='POST',
            user_agent='WordPress/6.8; https://example.org',
        )]
        suspicious = self.analyzer.find_suspicious_patterns({'bounce_session_keys': set()})
        self.assertEqual(suspicious['suspicious_request_count'], 0)


if __name__ == '__main__':
    unittest.main()
