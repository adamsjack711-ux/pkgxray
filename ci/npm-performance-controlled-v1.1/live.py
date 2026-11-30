"""Built-in reviewed capability path. No file/env/provider/force override exists."""
import platform
from common import Refusal
_SECRET=object()
class _LivePermit:
 def __init__(self,secret,provenance):
  if secret is not _SECRET:raise Refusal('LIVE_PERMIT_REQUIRED')
  self._seal=secret;self.provenance=provenance
def require_permit(value):
 if type(value)is not _LivePermit or value._seal is not _SECRET:raise Refusal('LIVE_PERMIT_REQUIRED')
 return value.provenance
def current_gate():
 # Current verified collectors expose completion-only storage statistics. No
 # currently reviewed provider supplies a pending-aware physical upper bound.
 # New hardware alone cannot turn this into true; a separate reviewed provider
 # implementation/manifest is required. No JSON telemetry is an admission API.
 return {'eligible':False,'reason':'UNKNOWN_IO_BOUND','attempts':0,'platform':platform.system(),'io':{'verified':False,'pendingCovered':False,'completedOnly':True,'fractionUpperBound':None},'unobserved':['quietWindow','CPU/load','memory/PSI','otherContainers','authorityCurrentness'],'source':'builtin-reviewed-capability-refusal-v1'}
