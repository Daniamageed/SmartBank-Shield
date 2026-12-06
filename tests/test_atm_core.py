import pytest
from atm_core.auth import PinAuthenticator
from atm_core.banks import create_bank
from atm_core.exceptions import AuthenticationError, MaxLimitExceeded

def test_demo_authentication():
    auth = PinAuthenticator()
    card = auth.authenticate("1111-2222-3333-4444", "1234")
    assert card.bank_code == "HDFC"

def test_failed_authentication():
    auth = PinAuthenticator()
    with pytest.raises(AuthenticationError):
        auth.authenticate("1111-2222-3333-4444", "0000")

def test_bank_withdrawal():
    bank = create_bank("HDFC")
    before = bank.balance
    bank.withdraw(1000)
    assert bank.balance == before - 1000

def test_withdrawal_limit():
    bank = create_bank("HDFC")
    for _ in range(3):
        bank.withdraw(1000)
    with pytest.raises(MaxLimitExceeded):
        bank.withdraw(1000)
