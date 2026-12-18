#!/usr/bin/env python3
"""Generate the deterministic keyrot example trees.

Usage:
    python tools/make_demo.py           # write examples/
    python tools/make_demo.py --check   # verify examples/ without writing

The certificates and keys were generated once with OpenSSL and ssh-keygen and
are embedded below, so regenerating the examples never needs those tools and
produces identical bytes on every machine.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Dict

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "examples"

# Relative output path -> file content.
FILES: Dict[str, str] = {
    "clean/certs/leaf-ec.pem": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIBijCCATGgAwIBAgIUDU6w5HIUKxhGepjMydE2obUAZwUwCgYIKoZIzj0EAwIw\n"
        "GzEZMBcGA1UEAwwQY2xlYW4tZWMuZXhhbXBsZTAeFw0yNjAxMDEwMDAwMDBaFw0y\n"
        "ODAxMDEwMDAwMDBaMBsxGTAXBgNVBAMMEGNsZWFuLWVjLmV4YW1wbGUwWTATBgcq\n"
        "hkjOPQIBBggqhkjOPQMBBwNCAARW3N9hCSDaxgvu5dofHwijxO6Nlic8suhJqVVH\n"
        "zQ24+grJTHVv8bDPTmkxXxd7F9Cacwk5v5fJypPm7N4k6juqo1MwUTAdBgNVHQ4E\n"
        "FgQU7hQyQrYKb1IbDMsd33CZlGRCMLEwHwYDVR0jBBgwFoAU7hQyQrYKb1IbDMsd\n"
        "33CZlGRCMLEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiAPQeKA\n"
        "XmfcNxH85J/rMGXOK8imMEjasPuYMRlomy1PmAIgLixTmr+NToLzM1pQtxfrn3TM\n"
        "GfNyveDItsnqXCwN/r0=\n"
        "-----END CERTIFICATE-----\n"
    ),
    "clean/certs/leaf-rsa.pem": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIDbzCCAlegAwIBAgIUBvgn3iGJwGfuAiQCb9BEFybQENowDQYJKoZIhvcNAQEL\n"
        "BQAwMDEWMBQGA1UEAwwNY2xlYW4uZXhhbXBsZTEWMBQGA1UECgwNQ2xlYW4gRXhh\n"
        "bXBsZTAeFw0yNjAxMDEwMDAwMDBaFw0zMTAxMDEwMDAwMDBaMDAxFjAUBgNVBAMM\n"
        "DWNsZWFuLmV4YW1wbGUxFjAUBgNVBAoMDUNsZWFuIEV4YW1wbGUwggEiMA0GCSqG\n"
        "SIb3DQEBAQUAA4IBDwAwggEKAoIBAQCKtvA9FEf0yQ6lzrNk6sdE7yc0Es0G+XRm\n"
        "qvFWj1ldJ1sV2Ia8NYGKhHayV/cqlyljhXH92BvExTphd4a4LpTSLANxM00Tfbd6\n"
        "26enhXL1YKYOux2V0n+Yy1JEs2KRfo8D3RFc5INGXqT+7ryPc0oEj1T0TqCgo71V\n"
        "dpdVySFO3t8mkYPmyKe3s1L+HFbqZ+Q85wdV9yOZnLJMW4LBri2PNpmguevWFFLS\n"
        "jYF7jpf5ZAuuCDr9BtoSbzhhiatycFU6kpI/bn6jturVTUvWNnQjniLBTZ+Ho+vz\n"
        "T3+mb0NwI0hKO7U76SxvRYLxlg08usSJvsSCpeUVgzJGcI1evmkJAgMBAAGjgYAw\n"
        "fjAdBgNVHQ4EFgQUGDx/hijAagxhNPFRFJjT2weYrR0wHwYDVR0jBBgwFoAUGDx/\n"
        "hijAagxhNPFRFJjT2weYrR0wDwYDVR0TAQH/BAUwAwEB/zArBgNVHREEJDAigg1j\n"
        "bGVhbi5leGFtcGxlghF3d3cuY2xlYW4uZXhhbXBsZTANBgkqhkiG9w0BAQsFAAOC\n"
        "AQEAbQxM1LeAmwkUFALpDA8HlrjHky5AJVhPaoeg7qJ0RrhwoyufmxmIMfWsIz1R\n"
        "A1akevvhMGr7OCddiF8OlFKjX0LNuiHpPVlU4y9CccNuFJfv/bTCI4a0NH5JYQ1Y\n"
        "AWypQQjHHjGUN+mgekl3o5R9Q8VU0VIGHocp0/R7JRTyXRABY20z9ksP+57DuwIe\n"
        "2Vh/Ceovi4PpvNltiTkfeBNTvw3zGThpBS3lIgtGLSHIdjwBGHGH/8PxeJoNJp+f\n"
        "CWzqKHMTpcV0tJ9wpZ7MrHePjTG1znq4XysXiZec/YA0prc9HRJMnTk7XuWx5TX2\n"
        "c9/aH35meRq2ndG4HK/zf6DfyQ==\n"
        "-----END CERTIFICATE-----\n"
    ),
    "clean/ssh/authorized_keys": (
        "# clean host access\n"
        'from="10.0.0.0/8",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM1Nuhh6QvsYY5w4IASeAV9zyBJwcajAunoZATCjjKsN clean-ops@clean\n'
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDVgFC8CIkgE4nbjDmzlxhaadSCmmmpc+SFvZsKHm2n5pCH9L0UgXaW1X1YeBjOJk1VGqBYHwoYz4AFpomsHwldoMIq5awU8i6PJrsVd1sO1DAlk4QWswn07VPRBhG2rCDYDrYOZfLjOOH/YmFH6v3b9pgiW96YfJVYeKqeBXREwOlcxLyeaqamdj7Zm/G0gq5sH+F1DOuWQxj6tTsBnUCrbodoRkwFjKmeKmQnQtpm0cUNjIC74TZzUFkkzcx/5wm4Fali81hS4BNz4HBaaS99tevIRLZIFyqOrdNmg4pj+lpc9zbm3E+oljGQeCxuiK1gwZx+gobO9fhOx/kvzZbb clean-backup@clean\n"
    ),
    "root/broken/malformed.pem": (
        "-----BEGIN CERTIFICATE-----\nnot-valid-base64!!!\n-----END CERTIFICATE-----\n"
    ),
    "root/certs/expired.pem": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIDFTCCAf2gAwIBAgIUTGYyKPlhSlFqWraoSMTtPWMn8cAwDQYJKoZIhvcNAQEL\n"
        "BQAwGjEYMBYGA1UEAwwPZXhwaXJlZC5leGFtcGxlMB4XDTI1MDEwMTAwMDAwMFoX\n"
        "DTI2MDEwMTAwMDAwMFowGjEYMBYGA1UEAwwPZXhwaXJlZC5leGFtcGxlMIIBIjAN\n"
        "BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAt9oRIxoeaTtYHbLidVWZv+4IdQCt\n"
        "3/qSwxjXObzgktIrZQjr20mUcrD7LI7LXx+jCsRtjAoLvaBV5JwRqSGaA7xBXI2O\n"
        "SvOsZ94zq2UzN10D9ZuPnKhNBDPuKGwXe/a9tYrDtthnBDic8k/iwPWHAwpG5Zi2\n"
        "XLIQoyooW5JSgL+h6TeUCGutyWvjxATDM4iZx2nlTdRNXoT3o7ojnEHQ/+qmcJ3t\n"
        "hxBpG6z0VZkmGg25gwZyWX8ZFGQZiHz6tN19UPG1kMd5wSTNtZ/ZzvRIhzrKe27Y\n"
        "j0pJp5s87N2HuSeiSzNxyNs8j+lO1BfsH6jr+MhSXA30/493IcYhbQNrHQIDAQAB\n"
        "o1MwUTAdBgNVHQ4EFgQUmI/sHXTzfzHNLXEnSurjnFROYwkwHwYDVR0jBBgwFoAU\n"
        "mI/sHXTzfzHNLXEnSurjnFROYwkwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0B\n"
        "AQsFAAOCAQEAIOdJDloC+HpnjUQDbJmPlNdywYFEbQGqtxfCDanwJnILmTAcRR2B\n"
        "nvIgmwH+5mboUThv7hHUXXkUIY/Bzve6Tt5IWuwccLNToC8Mj53APanqCWEM8Pik\n"
        "DJHBzkOYlJD+A+BUaf2h3GBoDXhHeFC9j6GXf/u7UUIISnumwUwLDDTsFl0BMRIx\n"
        "KnxTSIJwdVjXUQrhE14RWc2RWYj+AFNAMM9WjbtLLn+rTMpMtDbwevjMZ6LEOTmV\n"
        "dkd3zGmANzHAzAxhmrVF0VoDVP/JWK4DCXTBr37ljmpqA/luR2+Dt1KeQ8YmYxOV\n"
        "/Mndg7PMm+mYxeYVPjrftecY3lMhkJ42eg==\n"
        "-----END CERTIFICATE-----\n"
    ),
    "root/certs/expiring.pem": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIBjDCCATGgAwIBAgIUGMFCQqACVQHYVsKExvX4BFzL4DwwCgYIKoZIzj0EAwIw\n"
        "GzEZMBcGA1UEAwwQZXhwaXJpbmcuZXhhbXBsZTAeFw0yNjAxMDEwMDAwMDBaFw0y\n"
        "NjEyMzEwMDAwMDBaMBsxGTAXBgNVBAMMEGV4cGlyaW5nLmV4YW1wbGUwWTATBgcq\n"
        "hkjOPQIBBggqhkjOPQMBBwNCAARW3N9hCSDaxgvu5dofHwijxO6Nlic8suhJqVVH\n"
        "zQ24+grJTHVv8bDPTmkxXxd7F9Cacwk5v5fJypPm7N4k6juqo1MwUTAdBgNVHQ4E\n"
        "FgQU7hQyQrYKb1IbDMsd33CZlGRCMLEwHwYDVR0jBBgwFoAU7hQyQrYKb1IbDMsd\n"
        "33CZlGRCMLEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEAlupB\n"
        "fHVp1oEsOhxdyPU7Nkg3Iy1fmsgnAs7Ynj9d6YcCIQC4DS1YsU3cWB6G4c8DlUyL\n"
        "10f2wNU7iK4PYxJsTQwswg==\n"
        "-----END CERTIFICATE-----\n"
    ),
    "root/certs/not-yet-valid.pem": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIDEzCCAfugAwIBAgIUFVO2n6jlPpK+2PLvkBmr+3S8Z0EwDQYJKoZIhvcNAQEL\n"
        "BQAwGTEXMBUGA1UEAwwOZnV0dXJlLmV4YW1wbGUwHhcNMjcwMTAxMDAwMDAwWhcN\n"
        "MjgwMTAxMDAwMDAwWjAZMRcwFQYDVQQDDA5mdXR1cmUuZXhhbXBsZTCCASIwDQYJ\n"
        "KoZIhvcNAQEBBQADggEPADCCAQoCggEBAIq28D0UR/TJDqXOs2Tqx0TvJzQSzQb5\n"
        "dGaq8VaPWV0nWxXYhrw1gYqEdrJX9yqXKWOFcf3YG8TFOmF3hrgulNIsA3EzTRN9\n"
        "t3rbp6eFcvVgpg67HZXSf5jLUkSzYpF+jwPdEVzkg0ZepP7uvI9zSgSPVPROoKCj\n"
        "vVV2l1XJIU7e3yaRg+bIp7ezUv4cVupn5DznB1X3I5mcskxbgsGuLY82maC569YU\n"
        "UtKNgXuOl/lkC64IOv0G2hJvOGGJq3JwVTqSkj9ufqO26tVNS9Y2dCOeIsFNn4ej\n"
        "6/NPf6ZvQ3AjSEo7tTvpLG9FgvGWDTy6xIm+xIKl5RWDMkZwjV6+aQkCAwEAAaNT\n"
        "MFEwHQYDVR0OBBYEFBg8f4YowGoMYTTxURSY09sHmK0dMB8GA1UdIwQYMBaAFBg8\n"
        "f4YowGoMYTTxURSY09sHmK0dMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEL\n"
        "BQADggEBAGGH9fjOG/u0J3i2F3dgpN357LfOrwLrHyCYD6KWetdrZv/m1/r11NxE\n"
        "PcsQqaSR79uG1wKfpnxFm4iqPgB15/KG4CStDQP/7U3iDSWFDoa9710msPp/ZrbY\n"
        "ydlueymX1+iYpTcqQ4nqw7K99DiCQ3ZeXqqsdzk3+tBWADJeIWc73X41Wtv1p/2+\n"
        "lntl6Xv87fobZF4OCSFX+zf64GzDANDIgKjwM7VOBzTfFq1LQiJMdF8uY+Occs48\n"
        "yDjEgNSokNzf3Nj4XJUin0Vg8KZQMZ7jcow5VGVkVVAGoKtKFtYHs6bgROUPdjzG\n"
        "gFPvDviHlRW8RSbHm6zrXu/tcRaOoGc=\n"
        "-----END CERTIFICATE-----\n"
    ),
    "root/certs/weak-key.pem": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIICEjCCAXugAwIBAgIUauLBegHDtuAKX0MqygUzhyJ0/icwDQYJKoZIhvcNAQEL\n"
        "BQAwGzEZMBcGA1UEAwwQd2Vhay1rZXkuZXhhbXBsZTAeFw0yNjAxMDEwMDAwMDBa\n"
        "Fw0yODAxMDEwMDAwMDBaMBsxGTAXBgNVBAMMEHdlYWsta2V5LmV4YW1wbGUwgZ8w\n"
        "DQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBALClpcE/SazuirW1K4ot163CTfigLqSS\n"
        "mnlWgFGJqgj4EpLqw4yyNGpz12j05OVz5wGTtNz4B5jxvbXBuNwV6Tso9SsD21Ey\n"
        "QY/lqPCMxbeJnXz8cMaOAGWZrI61ZIl1piWKK1g4M3ugs3LMs8hKeHKVB/1VBD1D\n"
        "hpq6kofdkS5TAgMBAAGjUzBRMB0GA1UdDgQWBBQDfHA2lJiEXTDik2qUkaC73bN9\n"
        "gzAfBgNVHSMEGDAWgBQDfHA2lJiEXTDik2qUkaC73bN9gzAPBgNVHRMBAf8EBTAD\n"
        "AQH/MA0GCSqGSIb3DQEBCwUAA4GBAE+NVOTmrmkgHlPneA4DBzRi5KloXl+g1sI3\n"
        "uZ0gAQZ3COcEWyft6eY14zTQQlaqhVcdNN/Fdkzphm8cGdz9WNVn1r7o36QIRVGb\n"
        "0KtHjZodkpIGIyHi2y1u6epgKq30EpbJ1FFmToujj4tXvJ3tVfKCPazA0poAgJXF\n"
        "xbV92JdP\n"
        "-----END CERTIFICATE-----\n"
    ),
    "root/certs/weak-signature.pem": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIDFzCCAf+gAwIBAgIUDUrFnAnU/MfgblH1PfjaqR2OqRQwDQYJKoZIhvcNAQEF\n"
        "BQAwGzEZMBcGA1UEAwwQd2Vhay1zaWcuZXhhbXBsZTAeFw0yNjAxMDEwMDAwMDBa\n"
        "Fw0yODAxMDEwMDAwMDBaMBsxGTAXBgNVBAMMEHdlYWstc2lnLmV4YW1wbGUwggEi\n"
        "MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCKtvA9FEf0yQ6lzrNk6sdE7yc0\n"
        "Es0G+XRmqvFWj1ldJ1sV2Ia8NYGKhHayV/cqlyljhXH92BvExTphd4a4LpTSLANx\n"
        "M00Tfbd626enhXL1YKYOux2V0n+Yy1JEs2KRfo8D3RFc5INGXqT+7ryPc0oEj1T0\n"
        "TqCgo71VdpdVySFO3t8mkYPmyKe3s1L+HFbqZ+Q85wdV9yOZnLJMW4LBri2PNpmg\n"
        "uevWFFLSjYF7jpf5ZAuuCDr9BtoSbzhhiatycFU6kpI/bn6jturVTUvWNnQjniLB\n"
        "TZ+Ho+vzT3+mb0NwI0hKO7U76SxvRYLxlg08usSJvsSCpeUVgzJGcI1evmkJAgMB\n"
        "AAGjUzBRMB0GA1UdDgQWBBQYPH+GKMBqDGE08VEUmNPbB5itHTAfBgNVHSMEGDAW\n"
        "gBQYPH+GKMBqDGE08VEUmNPbB5itHTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3\n"
        "DQEBBQUAA4IBAQAXc2bL8Ko5XDy0chwoVCmhOjsWtM1ZQMd4Jg1exM6cMI57+7/P\n"
        "hoQ3gxwOtkJbxGRJz9SB1xC+sGHr8DEeF9WIk4g2jiPWWdjN/20xo7kkyNwOb5Xe\n"
        "gQFa+zTGNast+MaLCKiPBLdBu6v4ErU8BzSoQWo+nAJcMoAaKXxBio2zHlZ1k/tF\n"
        "P7q5B2Fh6OAKWG087taZOOH6Hk+8vY4f5UzQJ6FsOk6g08CD7ONW8joZlXIxVeE6\n"
        "kjgJMY4XRK8WhhfU6zMPNvHdSGb+9SxybhwQUpXIT9ICPyl6ZF0cHSyHeKAOzy+A\n"
        "Iwq02UxYned/OKISDiC3f8vHrWfuxLBPzA9k\n"
        "-----END CERTIFICATE-----\n"
    ),
    "root/keys/bundle.pem": (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIDEzCCAfugAwIBAgIURBqwS2EJVDnORTTqLa/TuqDvQugwDQYJKoZIhvcNAQEL\n"
        "BQAwGTEXMBUGA1UEAwwOYnVuZGxlLmV4YW1wbGUwHhcNMjYwMTAxMDAwMDAwWhcN\n"
        "MjgwMTAxMDAwMDAwWjAZMRcwFQYDVQQDDA5idW5kbGUuZXhhbXBsZTCCASIwDQYJ\n"
        "KoZIhvcNAQEBBQADggEPADCCAQoCggEBAIq28D0UR/TJDqXOs2Tqx0TvJzQSzQb5\n"
        "dGaq8VaPWV0nWxXYhrw1gYqEdrJX9yqXKWOFcf3YG8TFOmF3hrgulNIsA3EzTRN9\n"
        "t3rbp6eFcvVgpg67HZXSf5jLUkSzYpF+jwPdEVzkg0ZepP7uvI9zSgSPVPROoKCj\n"
        "vVV2l1XJIU7e3yaRg+bIp7ezUv4cVupn5DznB1X3I5mcskxbgsGuLY82maC569YU\n"
        "UtKNgXuOl/lkC64IOv0G2hJvOGGJq3JwVTqSkj9ufqO26tVNS9Y2dCOeIsFNn4ej\n"
        "6/NPf6ZvQ3AjSEo7tTvpLG9FgvGWDTy6xIm+xIKl5RWDMkZwjV6+aQkCAwEAAaNT\n"
        "MFEwHQYDVR0OBBYEFBg8f4YowGoMYTTxURSY09sHmK0dMB8GA1UdIwQYMBaAFBg8\n"
        "f4YowGoMYTTxURSY09sHmK0dMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEL\n"
        "BQADggEBACYt+kKEg/Gdy9SXQ52R9sO38PddXPKc3LSKAFKfb96IMhBdDsiBo7at\n"
        "WhvPqrjDP2Dd5tSFVRoRWyopWgH41rwB43CZw/pM5te1uUEuqr7eO8rnmOymf+I3\n"
        "lCh8ly39QNZMQvgeehuxiZ9SSY2GvW65JdBQocNyny3CVWk9+aagILjrB8vkblmB\n"
        "7smD0OuBdPGECrmqxxA3loDX1LU60JbDxLhwbQ6SJTojjRPmikNumkMlmUY9sJc7\n"
        "ztrgRdyJRkXG2V9orSyUhFdGgkQ/LMX0SkIxbwp/o9jRXLmHv151+FDiKqFLvNRZ\n"
        "iHWsWvVKsnNCxpCGnV7PKpm0d3/7x6c=\n"
        "-----END CERTIFICATE-----\n"
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHcCAQEEIHL3CAVtsI9xircpln1YlJYDMHEUYM1UGNqt9RJOX6NzoAoGCCqGSM49\n"
        "AwEHoUQDQgAEVtzfYQkg2sYL7uXaHx8Io8TujZYnPLLoSalVR80NuPoKyUx1b/Gw\n"
        "z05pMV8XexfQmnMJOb+XycqT5uzeJOo7qg==\n"
        "-----END EC PRIVATE KEY-----\n"
    ),
    "root/keys/weak-rsa.pem": (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIICWwIBAAKBgQCwpaXBP0ms7oq1tSuKLdetwk34oC6kkpp5VoBRiaoI+BKS6sOM\n"
        "sjRqc9do9OTlc+cBk7Tc+AeY8b21wbjcFek7KPUrA9tRMkGP5ajwjMW3iZ18/HDG\n"
        "jgBlmayOtWSJdaYliitYODN7oLNyzLPISnhylQf9VQQ9Q4aaupKH3ZEuUwIDAQAB\n"
        "AoGAaltiAId9cZyycZNiYrEVUe5SiebQDpCiZ3o4il9rvDi43jJxiO3m901GHlCM\n"
        "3MY7CU0IsZ643FJ42c2I4yJiKRdFWefh3VFcdB1z6oCKlW/irAOyvl8hrvr3D8iH\n"
        "2L2Zpqw6ZLvgNGrvg9VLAi2vuT0gPX/3vqnY3Sv5IlSSInECQQDdov7Z1m9fs/yI\n"
        "AyMGitukHhFdVIObZBRxTL9ZNqc5bWC2Nk3w51kUpeo6XlcsvV/rBFjyx7LJhAUK\n"
        "PuH5hL+JAkEAzAj2sMwJAcqzOk1eX4/4y90rQruh74P+ZVOMvx0AN/08S0rY6wDM\n"
        "HczvvbLqDLoc+wld4vOo88MgwTMLjJqL+wJAJJJGty85BXOvkcnit6ul/nivqNTP\n"
        "Oo7TCLb/Q/tOsJ0pvidLyRqDinKuKZ9zhwBgmWkIPFdTWwkbw8sIgqGy8QJACUCu\n"
        "zz2xet9SWWaAzRyeT8Br4c7YfSAjPT0YuOH7zI4zWca/J4kVuJQ+mv+uFX2rKsc1\n"
        "9sDN/J/wsFI8R9gKWQJAdUhEAt69KJm2KEetEXs9EsIkGSoF20GNE7mfn4IcrFE8\n"
        "KHrRwNwlB3vvsKXlE4tczTE7rPoELMihyXTq9LVMaA==\n"
        "-----END RSA PRIVATE KEY-----\n"
    ),
    "root/ssh/authorized_keys": (
        "# main host access\n"
        'from="10.0.0.0/8",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA7j7RcU+ujmnCgPbydkIYDhyjy7+G9e7YwtL9ZovjYs ops@clean\n'
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDa+cpzIrLk7IOOpXuZy85uqsj8uRkC3ey+4q3QiB5V2L309erQQByeLDXiz2VnDMBVw7LasvMCMsnoie1u30JPWSEn97xQzKASpQImsoTjigLZHcTKjUWv7+Og20oyqcGI6IKr9EsEvTYrx4owDm+wKCkNwJfNtJzNJrAoWFXZcw== legacy@old\n"
        'from="*" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC3nFHbX5OwtVbApwx6UHLsBZk+zsnVayTI7F1DBbwRfR8Io+IArpM6r867/OmBTjy5m0eCDvS3N9bTD7UMcehs7BS9Xa4RnYN18/mjHlHmmVkLZe29Nta1tTdG3Eaj59QV82KXipPGP9M8qQepjEKzh1kvQwc0JuOcz2+PyTx1dnr4IMS3EWWcOE4eQG62XRm/2JJ7BmkJJG4TlwzCvp/8nce2E+fsjwDdxb1kzXUtOX2R3yc6Sv80H6bxsXudsRIM0Y9D+YUNYR7c0lY8XOBrtg/F9mZEMIKsu9RxfL4+P/lnk5K4iIVcOfVKYdCi9oxrJSlLbgNabUErAhAl2f9h shared@fleet\n'
    ),
    "root/ssh/deploy/authorized_keys": (
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDa+cpzIrLk7IOOpXuZy85uqsj8uRkC3ey+4q3QiB5V2L309erQQByeLDXiz2VnDMBVw7LasvMCMsnoie1u30JPWSEn97xQzKASpQImsoTjigLZHcTKjUWv7+Og20oyqcGI6IKr9EsEvTYrx4owDm+wKCkNwJfNtJzNJrAoWFXZcw== deploy@fleet\n"
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC3nFHbX5OwtVbApwx6UHLsBZk+zsnVayTI7F1DBbwRfR8Io+IArpM6r867/OmBTjy5m0eCDvS3N9bTD7UMcehs7BS9Xa4RnYN18/mjHlHmmVkLZe29Nta1tTdG3Eaj59QV82KXipPGP9M8qQepjEKzh1kvQwc0JuOcz2+PyTx1dnr4IMS3EWWcOE4eQG62XRm/2JJ7BmkJJG4TlwzCvp/8nce2E+fsjwDdxb1kzXUtOX2R3yc6Sv80H6bxsXudsRIM0Y9D+YUNYR7c0lY8XOBrtg/F9mZEMIKsu9RxfL4+P/lnk5K4iIVcOfVKYdCi9oxrJSlLbgNabUErAhAl2f9h deploy@fleet\n"
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBMmYsfsN9U4N067XkJvXALkij90N3Y3pUSGM3iWujgmIkRk40ssJaDmW8yycCuglIYPsJ6N27fXZO65WxdV++jE= deploy@new\n"
    ),
    "root/ssh/ops/authorized_keys": 'permitopen="*" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC3nFHbX5OwtVbApwx6UHLsBZk+zsnVayTI7F1DBbwRfR8Io+IArpM6r867/OmBTjy5m0eCDvS3N9bTD7UMcehs7BS9Xa4RnYN18/mjHlHmmVkLZe29Nta1tTdG3Eaj59QV82KXipPGP9M8qQepjEKzh1kvQwc0JuOcz2+PyTx1dnr4IMS3EWWcOE4eQG62XRm/2JJ7BmkJJG4TlwzCvp/8nce2E+fsjwDdxb1kzXUtOX2R3yc6Sv80H6bxsXudsRIM0Y9D+YUNYR7c0lY8XOBrtg/F9mZEMIKsu9RxfL4+P/lnk5K4iIVcOfVKYdCi9oxrJSlLbgNabUErAhAl2f9h ops@fleet\n',
}

# Git does not preserve permission bits; the root private keys are intentionally
# group/world readable (0644) so the permission finding is reproducible.
MODES: Dict[str, int] = {
    "root/keys/bundle.pem": 0o644,
    "root/keys/weak-rsa.pem": 0o644,
}


def files() -> Dict[str, str]:
    return dict(FILES)


def main(argv: object = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the keyrot example trees.")
    parser.add_argument(
        "--out", default=str(DEFAULT_OUT), help="output directory (default: examples/)"
    )
    parser.add_argument("--check", action="store_true", help="verify without writing")
    args = parser.parse_args(argv)
    out = Path(args.out)
    expected = files()
    if args.check:
        stale = []
        for name in sorted(expected):
            path = out / name
            if not path.is_file() or path.read_text(encoding="utf-8") != expected[name]:
                stale.append(name)
        for path in sorted(out.rglob("*")) if out.is_dir() else []:
            if path.is_file():
                rel = path.relative_to(out).as_posix()
                if rel not in expected:
                    stale.append(rel)
        if stale:
            sys.stdout.write("examples/ is out of date: {}\n".format(", ".join(sorted(stale))))
            return 1
        sys.stdout.write("examples/ is up to date ({} files)\n".format(len(expected)))
        return 0
    for name, content in expected.items():
        target = out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    for name, mode in MODES.items():
        os.chmod(str(out / name), mode)
    sys.stdout.write("wrote {} files to {}\n".format(len(expected), out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
