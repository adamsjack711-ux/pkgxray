"""Typed complete copied-control qualification shared by compiler and tests."""
def validate(record,expected):
 if any(type(record.get(k))is not int for k in ['passed','total','skipped'])or record['passed']!=record['total']or record['total']!=len(expected)or record['skipped']!=0:raise ValueError('Typed complete control counters required')
 rows=record.get('rows');
 if not isinstance(rows,list)or len(rows)!=len(expected):raise ValueError('Control rows missing')
 for row,want in zip(rows,expected):
  if row.get('id')!=want['id']or row.get('expected')!=want['expected']or row.get('actual')!=want['expected']or row.get('passed')is not True or row.get('skipped')is not False:raise ValueError('Every expected control must actually pass without skip')
