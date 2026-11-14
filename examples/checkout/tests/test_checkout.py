from api.main import checkout


def test_checkout_total():
    assert checkout(2)["total"] == 5000
