from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)


def test_security_pdf_report_downloads_valid_pdf():
    response = client.get('/reports/security.pdf?days=7')
    assert response.status_code == 200
    assert response.headers['content-type'].startswith('application/pdf')
    assert response.content.startswith(b'%PDF-')
    assert 'attachment;' in response.headers.get('content-disposition', '')


def test_security_pdf_report_supports_atm_filter():
    response = client.get('/reports/security.pdf?days=30&atm_id=ATM-002')
    assert response.status_code == 200
    assert response.content.startswith(b'%PDF-')


def test_security_pdf_report_rejects_unknown_atm():
    response = client.get('/reports/security.pdf?atm_id=ATM-999')
    assert response.status_code == 404
