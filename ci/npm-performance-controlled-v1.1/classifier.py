"""Pure pressure mechanics. A clear synthetic interval is NOT a live permit."""
from common import assets,number
A,W=assets();T=A['classifier']['thresholds']
def result(state):return {'state':state,'clear':state=='CLEAR_SUPPORTED_INTERVAL','performanceCredit':False}
def interval(o):
 if not isinstance(o,dict):return result('UNKNOWN_COUNTERS')
 if any(type(o.get(k))is not bool for k in ['acceptanceActive','authorityValid','referenceValid','ownershipComplete','countersStable']):return result('UNKNOWN_COUNTERS')
 if type(o.get('otherGuestContainers'))is not int or o['otherGuestContainers']<0:return result('UNKNOWN_COUNTERS')
 if o.get('acceptanceActive')is True:return result('BLOCKED_ACTIVE_ACCEPTANCE')
 if o.get('authorityValid')is False:return result('BLOCKED_AUTHORITY')
 if o.get('referenceValid')is False or (type(o.get('otherGuestContainers'))is int and o['otherGuestContainers']!=0):return result('BLOCKED_REFERENCE_SCOPE')
 if o.get('ownershipComplete')is False:return result('UNKNOWN_OWNERSHIP')
 if o.get('countersStable')is False:return result('UNKNOWN_COUNTERS')
 io=o.get('io')
 if not isinstance(io,dict)or io.get('verified')is not True or io.get('pendingCovered')is not True or io.get('completedOnly')is not False:return result('UNKNOWN_IO_BOUND')
 if io.get('route')not in ['aggregate-pending-bound','physical-nonown-events']or io.get('units')!='ns'or io.get('allDevicesCovered')is not True:return result('UNKNOWN_IO_BOUND')
 fields=['heartbeatGapMs','hostLoad1m','hostNonOwnTotalCores5s','hostNonOwnTotalCores1s','hostNonOwnSingleCores5s','guestNonOwnCores5s','guestNonOwnCores1s','nonOwnLogicalIoBytesPerSecond5s','hostThermalState','hostMemoryPressure','hostSwapInDelta','hostSwapOutDelta','guestStealDelta','guestSwapInDelta','guestSwapOutDelta','guestOomDelta','guestMemoryEventsDelta','guestMemAvailableBytes','guestMemoryPsiDeltaUs','guestCpuIoPsiAvg10','guestCpuIoPsiFullDeltaUs']
 integerFields=['hostThermalState','hostMemoryPressure','hostSwapInDelta','hostSwapOutDelta','guestStealDelta','guestSwapInDelta','guestSwapOutDelta','guestOomDelta','guestMemoryEventsDelta','guestMemAvailableBytes','guestMemoryPsiDeltaUs','guestCpuIoPsiFullDeltaUs']
 if any(type(o.get(k))is not int for k in integerFields):return result('UNKNOWN_COUNTERS')
 if any(k not in o or not number(o[k])or o[k]<0 for k in fields)or any(o.get(k)is not True for k in ['authorityValid','referenceValid','ownershipComplete','countersStable']):return result('UNKNOWN_COUNTERS')
 if o.get('acceptanceActive')is not False or o.get('otherGuestContainers')!=0 or o.get('phase')not in ['arming','active']:return result('UNKNOWN_COUNTERS')
 if o['heartbeatGapMs']>T['maximumHeartbeatGapMs']:return result('UNKNOWN_COUNTERS')
 if o['hostThermalState']not in T['hostThermalAllowedStates']or o['hostMemoryPressure']not in T['hostDispatchMemoryPressureAllowedValues']:return result('PRESSURE_GLOBAL')
 if any(o[k]>0 for k in ['hostSwapInDelta','hostSwapOutDelta','guestStealDelta','guestSwapInDelta','guestSwapOutDelta','guestOomDelta','guestMemoryEventsDelta','guestMemoryPsiDeltaUs'])or o['guestMemAvailableBytes']<T['guestMemAvailableMinimumBytes']:return result('PRESSURE_GLOBAL')
 cpu=[('hostNonOwnTotalCores5s','hostNonOwnTotalCpuCoresMax5s'),('hostNonOwnTotalCores1s','hostNonOwnTotalCpuCoresMax1s'),('hostNonOwnSingleCores5s','hostNonOwnSinglePidCpuCoresMax5s'),('guestNonOwnCores5s','guestNonOwnTotalCpuCoresMax5s'),('guestNonOwnCores1s','guestNonOwnTotalCpuCoresMax1s')]
 if any(o[k]>T[t]for k,t in cpu):return result('CONTENDED_EXTERNAL_CPU')
 if o['nonOwnLogicalIoBytesPerSecond5s']>T['observedNonOwnPidLogicalIoBytesPerSecondMax5s']:return result('CONTENDED_EXTERNAL_LOGICAL_IO')
 fraction=io.get('fractionUpperBound')
 if not number(fraction)or fraction<0:return result('UNKNOWN_IO_BOUND')
 if fraction>T['wholeDeviceExternalServiceUpperBoundFractionMax']:return result('UNKNOWN_IO_ACTIVITY')
 if o['phase']=='arming'and(o['hostLoad1m']>5 or o['guestCpuIoPsiAvg10']>T['quietGuestCpuIoPsiAvg10MaximumPercent']or o['guestCpuIoPsiFullDeltaUs']>0):return result('QUIET_WINDOW_INCOMPLETE')
 # Own CPU/IO/logical bytes and active CPU/IO PSI are deliberately not external thresholds.
 return result('CLEAR_SUPPORTED_INTERVAL')
def window(observations):
 if not isinstance(observations,list)or not observations:return result('QUIET_WINDOW_INCOMPLETE')
 duration=0;last=None
 for o in observations:
  r=interval(o)
  if not r['clear']:return r
  if o.get('phase')!='arming':return result('QUIET_WINDOW_INCOMPLETE')
  start=o.get('startNs');end=o.get('endNs')
  if type(start)is not int or type(end)is not int or start<0 or end<0 or end<=start or(last is not None and start!=last):return result('UNKNOWN_COUNTERS')
  if end-start>1500000000:return result('UNKNOWN_COUNTERS')
  duration+=end-start;last=end
 return result('CLEAR_SUPPORTED_INTERVAL'if duration>=300000000000 else'QUIET_WINDOW_INCOMPLETE')
