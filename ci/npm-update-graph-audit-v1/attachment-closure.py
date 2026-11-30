"""Exact byte-ledger closure shared by compiler and copied mutation tests."""
def validate(values,expected):
 if len(values)!=len(expected)or len({x['file']for x in values})!=len(expected)or{x['file']:x['sha256']for x in values}!=expected:raise ValueError('Exact attachment closure')
