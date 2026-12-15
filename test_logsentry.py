import re

def test_success_status():
    assert "SUCCESS" in ["SUCCESS", "FAILED"]

def test_failed_status():
    assert "FAILED" in ["SUCCESS", "FAILED"]

def test_ip_format():
    pattern = r"\d{1,3}(\.\d{1,3}){3}"
    assert re.fullmatch(pattern, "192.168.1.50")

def test_invalid_ip():
    pattern = r"\d{1,3}(\.\d{1,3}){3}"
    assert not re.fullmatch(pattern, "invalid-ip")

def test_username():
    username = "admin"
    assert username.isalnum()