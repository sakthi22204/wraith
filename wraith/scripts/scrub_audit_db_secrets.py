#!/usr/bin/env python3
"""Dry-run/default-safe historical audit DB redaction scrub.

Scans audit log JSON fields for secret-like patterns and reports/redacts them.
By default runs in --dry-run mode and writes a JSON report. --apply requires
--backup-path to an existing sqlite/postgres dump path note or explicit ack.
"""
from __future__ import annotations

import argparse, json, os, re, sqlite3, sys
from copy import deepcopy

PATTERNS = [
    re.compile(r"(?im)^(authorization|cookie|set-cookie|proxy-authorization|x-api-key|x-csrf-token):\s*.*$"),
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-+/=]+"),
    re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd|session|csrf|authorization)\b([\"'=:\s]+)([^\s,;\"']+)"),
]

def redact_obj(obj):
    changed = False
    if isinstance(obj, str):
        red = obj
        for p in PATTERNS:
            if p.search(red):
                changed = True
                red = p.sub(lambda m: (m.group(1)+": [REDACTED]") if m.lastindex == 1 and ":" in m.group(0) else (m.group(1)+" [REDACTED]" if m.group(0).lower().startswith("bearer") else m.group(1)+m.group(2)+"[REDACTED]"), red)
        return red, changed
    if isinstance(obj, list):
        out=[]; 
        for v in obj:
            rv,c=redact_obj(v); changed|=c; out.append(rv)
        return out, changed
    if isinstance(obj, dict):
        out={}
        for k,v in obj.items():
            if re.search(r"(?i)auth|cookie|token|secret|password|session|csrf|authorization|key", str(k)):
                out[k]="[REDACTED]"; changed=True
            else:
                rv,c=redact_obj(v); changed|=c; out[k]=rv
        return out, changed
    return obj, False


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--db', required=True, help='sqlite db path')
    ap.add_argument('--table', default='audit_logs')
    ap.add_argument('--id-col', default='id')
    ap.add_argument('--json-cols', default='entry,request,response,metadata,details')
    ap.add_argument('--report', required=True)
    ap.add_argument('--apply', action='store_true')
    ap.add_argument('--i-have-backup', action='store_true')
    args=ap.parse_args()
    if args.apply and not args.i_have_backup:
        print('--apply requires --i-have-backup', file=sys.stderr); return 2
    cols=[c.strip() for c in args.json_cols.split(',') if c.strip()]
    conn=sqlite3.connect(args.db)
    conn.row_factory=sqlite3.Row
    cur=conn.cursor()
    cur.execute(f"PRAGMA table_info({args.table})")
    present={r[1] for r in cur.fetchall()}
    cols=[c for c in cols if c in present]
    if not cols:
        report={'db':args.db,'table':args.table,'dry_run':not args.apply,'scanned':0,'changed_rows':0,'changes':[],'note':'no json cols found'}
        with open(args.report,'w') as f: json.dump(report,f,indent=2)
        print(json.dumps({'dry_run':not args.apply,'scanned':0,'changed_rows':0,'report':args.report,'note':'no json cols found'}))
        return 0
    cur.execute(f"SELECT {args.id_col}, {', '.join(cols)} FROM {args.table}")
    rows=cur.fetchall()
    report={'db':args.db,'table':args.table,'dry_run':not args.apply,'scanned':len(rows),'changed_rows':0,'changes':[]}
    for row in rows:
        rid=row[args.id_col]
        updates={}
        row_changes=[]
        for c in cols:
            raw=row[c]
            if raw is None: continue
            try:
                obj=json.loads(raw) if isinstance(raw,str) else raw
            except Exception:
                obj, changed = redact_obj(str(raw))
                if changed:
                    updates[c]=obj; row_changes.append(c)
                continue
            red, changed = redact_obj(deepcopy(obj))
            if changed:
                updates[c]=json.dumps(red, ensure_ascii=False)
                row_changes.append(c)
        if updates:
            report['changed_rows']+=1
            report['changes'].append({'id':rid,'columns':row_changes})
            if args.apply:
                sets=', '.join([f"{c}=?" for c in updates])
                cur.execute(f"UPDATE {args.table} SET {sets} WHERE {args.id_col}=?", [*updates.values(), rid])
    if args.apply:
        conn.commit()
    with open(args.report,'w') as f: json.dump(report,f,indent=2)
    conn.close()
    print(json.dumps({'dry_run':not args.apply,'scanned':report['scanned'],'changed_rows':report['changed_rows'],'report':args.report}))
    return 0

if __name__=='__main__':
    raise SystemExit(main())
