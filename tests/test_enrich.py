"""Las fuentes en línea se simulan: las pruebas no dependen de la red ni de claves."""

from unittest import mock

from centinela import enrich


class FakeResponse:
    def __init__(self, data, status=200):
        self._data, self.status_code = data, status

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise enrich.requests.HTTPError(str(self.status_code))


def fake_get(url, headers=None, params=None, timeout=None):
    if "internetdb" in url:
        return FakeResponse({"ports": [22, 80], "vulns": ["CVE-2023-4966"], "tags": ["c2"]})
    if "rdap.org" in url:
        return FakeResponse({"events": [{"eventAction": "registration", "eventDate": "2099-01-01T00:00:00Z"}], "entities": []})
    if "virustotal" in url:
        return FakeResponse({"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "harmless": 50}}}})
    if "abuseipdb" in url:
        return FakeResponse({"data": {"abuseConfidenceScore": 97, "totalReports": 300, "countryCode": "RU", "isp": "X"}})
    if "otx" in url:
        return FakeResponse({"pulse_info": {"pulses": [{"name": "A"}, {"name": "B"}, {"name": "C"}]}})
    return FakeResponse({}, 404)


def test_offline_context():
    e = enrich.enrich("login-bancolombia.xyz", "domain", {}, online=False)
    assert e.verdict == "Sospechoso"
    assert "bancolombia" in e.results[0].summary


def test_private_ip_not_queried():
    with mock.patch.object(enrich.requests, "get") as g:
        e = enrich.enrich("10.1.1.1", "ipv4", {})
        g.assert_not_called()
    assert "privada" in e.results[0].summary


def test_ip_all_sources():
    keys = {"virustotal": "k", "abuseipdb": "k", "otx": "k"}
    with mock.patch.object(enrich.requests, "get", side_effect=fake_get):
        e = enrich.enrich("91.92.248.10", "ipv4", keys)
    sources = {r.source for r in e.results}
    assert {"Shodan InternetDB", "VirusTotal", "AbuseIPDB", "AlienVault OTX"} <= sources
    assert e.verdict == "Malicioso"


def test_missing_key_message():
    assert "VT_API_KEY" in enrich.virustotal("8.8.8.8", "ipv4", "").error


def test_network_error_is_reported():
    with mock.patch.object(enrich.requests, "get", side_effect=enrich.requests.ConnectionError("sin red")):
        r = enrich.shodan_internetdb("8.8.8.8")
    assert not r.ok and "sin red" in r.error
