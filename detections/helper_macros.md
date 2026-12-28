# Helper macros: add the step before

These macros look back in the logs and add one field, `earlier_activity`, to each result. We put that field in the finding title and description, so an analyst or an AI agent sees what happened just before.

Set `ctx_key` (an address, machine or account) and `ctx_t` (the time of the finding) first. Then call one lookup macro, then `mizan_ctx_finish`.

They use `append` with subsearches, so watch the subsearch limits on large data.

## mizan_azure_signin_sources

```spl
(index=mizan_replay sourcetype="mizan:entra:signIns-interactiveUser") OR (index=mizan_replay sourcetype="mizan:entra:signIns-servicePrincipal")
```

## mizan_ctx_ip: what did this address do before?

```spl
append [ search index=mizan_replay sourcetype="mizan:sentinel:MizanIIS_CL" "GET"
  | rex field=RawData "GET (?<u>/\S+)"
  | where match(u,"(?i)\.(sql|bak|dump|mdf|zip|7z|tar|tgz)$")
  | rex field=RawData "(?<ctx_key>\d+\.\d+\.\d+\.\d+):\d+ [0-9a-f]{32}"
  | rex field=RawData " (?<status>\d{3}) \d+ \d+ (?<bytes_out>\d+)"
  | where status="200" AND bytes_out>10000
  | eval ctx_t=_time, ctx_text=ctx_key." downloaded ".u." from ".mvindex(split(Computer,"."),0)." at ".strftime(_time,"%d %b %H:%M:%S %z")
  | where isnotnull(ctx_key) AND isnotnull(ctx_text)
  | table ctx_key ctx_t ctx_text ]
| append [ search index=mizan_replay sourcetype="mizan:sentinel:MizanIIS_CL"
  | rex field=RawData "(?<ctx_key>\d+\.\d+\.\d+\.\d+):\d+ [0-9a-f]{32}"
  | stats min(_time) as _time BY ctx_key Computer
  | eval ctx_t=_time, ctx_text="first web request from ".ctx_key." to ".mvindex(split(Computer,"."),0)." at ".strftime(_time,"%d %b %H:%M:%S %z")
  | where isnotnull(ctx_key) AND isnotnull(ctx_text)
  | table ctx_key ctx_t ctx_text ]
```

## mizan_ctx_host: what reached this machine before?

```spl
append [ search index=mizan_replay sourcetype="mizan:sentinel:AzureActivity" "runCommand/action"
  | rex field=_raw max_match=5 "(?i)virtualMachines/(?<vm>[a-z]+[0-9]+)"
  | eval ctx_key=mvindex(mvdedup(lower(vm)),0)
  | stats min(_time) as _time values(CallerIpAddress) as ip BY ctx_key CorrelationId
  | eval ctx_t=_time, ctx_text="Azure Run Command sent to ".ctx_key." from ".mvjoin(ip,", ")." at ".strftime(_time,"%d %b %H:%M:%S %z")
  | table ctx_key ctx_t ctx_text ]
| append [ search index=mizan_replay sourcetype="mizan:sentinel:MizanIIS_CL" "POST /uploads/"
  | rex field=RawData "POST (?<u>/uploads/\S+)"
  | rex field=RawData "(?<ip>\d+\.\d+\.\d+\.\d+):\d+ [0-9a-f]{32}"
  | eval ctx_key=lower(mvindex(split(Computer,"."),0)), ctx_t=_time, ctx_text="POST to script ".u." on ".ctx_key." from ".ip." at ".strftime(_time,"%d %b %H:%M:%S %z")
  | dedup ctx_key ctx_text
  | table ctx_key ctx_t ctx_text ]
```

## mizan_ctx_user: did this account sign in from outside before?

```spl
append [ search `mizan_azure_signin_sources`
  | where isnotnull(src) AND NOT match(src,"<REGEX OF YOUR KNOWN ADDRESSES>")
  | rename "properties.status.errorCode" as ec
  | where NOT match(ec,"^50126$")
  | eval ctx_key=lower(mvindex(user,0)), ctx_t=_time, ctx_text="sign-in as ".mvindex(user,0)." from outside address ".mvindex(src,0)." at ".strftime(_time,"%d %b %H:%M:%S %z").if(mvindex(ec,0)=="0"," (success)"," (code ".mvindex(ec,0).")")
  | table ctx_key ctx_t ctx_text ]
```

## mizan_ctx_finish: attach the latest earlier step

```spl
sort 0 ctx_key ctx_t
| streamstats last(ctx_text) as earlier_activity BY ctx_key
| where isnull(ctx_text) AND isnotnull(campaign)
| eval earlier_activity=coalesce(earlier_activity,"none found")
| fields - ctx_key ctx_t ctx_text
```

This last macro keeps only rows with a `campaign` value. If you remove the lab tag from the rules, change that condition too.
