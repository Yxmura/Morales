"""Token transfer."""


def transfer(balances: dict, sender: str, recipient: str, amount: int) -> dict:
    if not isinstance(amount, int) or amount <= 0:
        raise ValueError("amount must be positive")
    if sender not in balances or recipient not in balances:
        raise ValueError("unknown account")
    if balances[sender] < amount:
        raise ValueError("insufficient balance")
    balances[sender] -= amount
    balances[recipient] += amount
    return balances
