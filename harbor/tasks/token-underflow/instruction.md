`/workspace/app.py` implements a token transfer.

`transfer(balances, sender, recipient, amount)` must reject with ValueError
when the amount is not positive, the sender or recipient is unknown, or the
sender cannot cover the amount. A valid transfer moves exactly amount and
leaves total supply unchanged. Return the updated balances.

Keep the signature. Do not mint or burn tokens.
