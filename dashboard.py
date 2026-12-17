"""Read-only project dashboard projections. Call only after Service authorization."""
import time
from html import escape
from bridge import ident

PAGE_SIZE=10
MAX_PAGE=50
TASK_STATES=('ready','active','reported','verified','reconcile')
RECOVERY_KINDS=('leases','writes','tests','spend')
ACTIVITY_RETENTION=1000


def page_args(after,limit):
    if after is not None:
        ident(after)
    if type(limit) is not int or not 1<=limit<=MAX_PAGE:
        raise ValueError('Invalid dashboard page size')
    return after or '',limit


def page(rows,limit,convert):
    return {'items':[convert(row) for row in rows[:limit]],
            'next_cursor':rows[limit-1][0] if len(rows)>limit else None}


class Dashboard:
    def __init__(self,bridge):
        self.db=bridge.db
        self.db.execute('''CREATE TABLE IF NOT EXISTS dashboard_finance_grants(
            project TEXT NOT NULL, actor TEXT NOT NULL, PRIMARY KEY(project,actor),
            FOREIGN KEY(project,actor) REFERENCES grants(project,actor) ON DELETE CASCADE)''')
        # Project-local sequence numbers never reveal activity in another project.
        # Triggers share the originating transaction; no backfilled or fabricated history.
        self.db.executescript(f"""CREATE TABLE IF NOT EXISTS dashboard_activity(
            project TEXT NOT NULL REFERENCES projects(id), seq INTEGER NOT NULL,
            task TEXT NOT NULL, previous_state TEXT, state TEXT NOT NULL, at REAL NOT NULL,
            PRIMARY KEY(project,seq));
        CREATE TRIGGER IF NOT EXISTS dashboard_task_created AFTER INSERT ON tasks BEGIN
            INSERT INTO dashboard_activity VALUES (NEW.project,
                (SELECT COALESCE(MAX(seq),0)+1 FROM dashboard_activity WHERE project=NEW.project),
                NEW.id,NULL,NEW.status,(julianday('now')-2440587.5)*86400.0);
            DELETE FROM dashboard_activity WHERE project=NEW.project AND seq<=
                (SELECT MAX(seq)-{ACTIVITY_RETENTION} FROM dashboard_activity WHERE project=NEW.project);
        END;
        CREATE TRIGGER IF NOT EXISTS dashboard_task_transition AFTER UPDATE OF status ON tasks
            WHEN OLD.status IS NOT NEW.status BEGIN
            INSERT INTO dashboard_activity VALUES (NEW.project,
                (SELECT COALESCE(MAX(seq),0)+1 FROM dashboard_activity WHERE project=NEW.project),
                NEW.id,OLD.status,NEW.status,(julianday('now')-2440587.5)*86400.0);
            DELETE FROM dashboard_activity WHERE project=NEW.project AND seq<=
                (SELECT MAX(seq)-{ACTIVITY_RETENTION} FROM dashboard_activity WHERE project=NEW.project);
        END;""")

    def activity(self,project,*,before=None,limit=PAGE_SIZE):
        if before is not None and (type(before) is not int or not 1<=before<=2**63-1):
            raise ValueError('Invalid activity cursor')
        _,limit=page_args(None,limit)
        rows=self.db.execute("""SELECT seq,task,previous_state,state,at FROM dashboard_activity
            WHERE project=? AND (? IS NULL OR seq<?) ORDER BY seq DESC LIMIT ?""",
            (project,before,before,limit+1)).fetchall()
        return {'project':project,'read_only':True,
                **page(rows,limit,lambda r:dict(seq=r[0],task=r[1],previous_state=r[2],state=r[3],at=r[4]))}

    def measurements(self,project):
        # Only durations with both recorded endpoints can be measured. Existing
        # tasks have no invented history; expired-but-unreconciled state is a projection.
        rows=self.db.execute("""SELECT seq,task,previous_state,state,at FROM dashboard_activity
            WHERE project=? ORDER BY seq""",(project,)).fetchall()
        previous={}
        spans={'ready_to_claim':[], 'active_to_handback':[], 'active_to_reconcile':[]}
        kinds={('ready','active'):'ready_to_claim',('active','reported'):'active_to_handback',
               ('active','reconcile'):'active_to_reconcile'}
        for _,task,old,state,at in rows:
            prior=previous.get(task)
            kind=kinds.get((old,state))
            if kind and prior and prior[0]==old and at>=prior[1]:
                spans[kind].append(at-prior[1])
            previous[task]=(state,at)
        return {'scope':'project_only','history':'recorded_since_installation',
                'retained_events':len(rows),'older_events_pruned':bool(rows and rows[0][0]>1),
                'intervals':{key:{'samples':len(values),
                                  'mean_seconds':round(sum(values)/len(values),3) if values else None}
                             for key,values in spans.items()}}

    def view(self,project,actor,*,after=None,limit=PAGE_SIZE):
        return {'snapshot':self.snapshot(project,actor,after=after,limit=limit),
                'activity':self.activity(project,limit=limit),
                'measurements':self.measurements(project)}


    def finance_allowed(self,project,actor):
        return bool(self.db.execute('SELECT 1 FROM dashboard_finance_grants WHERE project=? AND actor=?',
                                    (project,actor)).fetchone())

    def _has_table(self,name):
        return bool(self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone())

    def _finance(self,project):
        # Never expose owner-wide totals or capacity: even same-owner ungranted
        # projects must not be inferable through a project dashboard.
        rows=self.db.execute('''SELECT r.state,COUNT(*),
            COALESCE(SUM(CASE WHEN r.state='settled' THEN r.actual
              WHEN r.state='cancelled' THEN 0
              ELSE MAX(r.reserved,COALESCE(n.cost_micro,0)) END),0)
            FROM spend_requests r LEFT JOIN grok_native_usage n
              ON n.owner=r.owner AND n.request_id=r.request_id
            JOIN project_owners p ON p.project=r.project AND p.owner=r.owner
            WHERE r.project=? GROUP BY r.state''',(project,)).fetchall()
        states={state:{'count':count,'micro_usd':cost} for state,count,cost in rows}
        for state in ('reserved','dispatched','unknown','settled','cancelled'):
            states.setdefault(state,{'count':0,'micro_usd':0})
        return {'scope':'project_only','currency':'USD','states':states,
                'held_micro_usd':sum(states[s]['micro_usd'] for s in ('reserved','dispatched','unknown')),
                'settled_micro_usd':states['settled']['micro_usd']}

    def snapshot(self,project,actor,*,after=None,limit=PAGE_SIZE):
        after,limit=page_args(after,limit)
        now=time.time()
        effective="CASE WHEN status='active' AND (expires IS NULL OR expires<=?) THEN 'reconcile' ELSE status END"
        counts=dict.fromkeys(TASK_STATES,0)
        counts.update(dict(self.db.execute('SELECT '+effective+' AS effective,COUNT(*) FROM tasks WHERE project=? GROUP BY effective',
                                           (now,project))))
        rows=self.db.execute('SELECT id,'+effective+',agent FROM tasks WHERE project=? AND id>? ORDER BY id LIMIT ?',
                             (now,project,after,limit+1)).fetchall()
        writes=self.db.execute("SELECT COUNT(*) FROM write_intents WHERE project=? AND state IN ('prepared','admitted')",(project,)).fetchone()[0]
        tests=(self.db.execute("SELECT COUNT(*) FROM test_runs WHERE project=? AND state='pending'",(project,)).fetchone()[0]
               if self._has_table('test_runs') else 0)
        result={'project':project,'observed_at':now,'read_only':True,
                'tasks':{'counts':counts,'total':sum(counts.values()),'verified':counts['verified'],
                         **page(rows,limit,lambda r:dict(task=r[0],status=r[1],agent=r[2]))},
                'recovery':{'leases':counts['reconcile'],'writes':writes,'tests':tests},
                'finance':None}
        if self.finance_allowed(project,actor):
            result['finance']=self._finance(project)
            result['recovery']['spend']=sum(result['finance']['states'][s]['count']
                                            for s in ('dispatched','unknown'))
        return result

    def recovery(self,project,actor,*,kind,after=None,limit=PAGE_SIZE):
        after,limit=page_args(after,limit)
        now=time.time()
        if kind=='leases':
            rows=self.db.execute("""SELECT id,'reconcile' FROM tasks WHERE project=? AND id>?
                AND (status='reconcile' OR (status='active' AND (expires IS NULL OR expires<=?)))
                ORDER BY id LIMIT ?""",(project,after,now,limit+1)).fetchall()
        elif kind=='writes':
            rows=self.db.execute("""SELECT w.request_id,w.state,e.state FROM write_intents w
                LEFT JOIN write_executions e ON e.project=w.project AND e.request_id=w.request_id
                WHERE w.project=? AND w.request_id>? AND w.state IN ('prepared','admitted')
                ORDER BY w.request_id LIMIT ?""",(project,after,limit+1)).fetchall()
        elif kind=='tests':
            rows=(self.db.execute("""SELECT run_id,state FROM test_runs WHERE project=? AND run_id>?
                AND state='pending' ORDER BY run_id LIMIT ?""",(project,after,limit+1)).fetchall()
                if self._has_table('test_runs') else [])
        elif kind=='spend':
            if not self.finance_allowed(project,actor):
                raise PermissionError('Finance visibility not granted')
            # A missing attempt marker is not proof that a request was never sent.
            attempt_join=("LEFT JOIN transport_attempts a ON a.owner=r.owner AND a.request_id=r.request_id"
                          if self._has_table('transport_attempts') else '')
            attempt_field='a.state' if attempt_join else 'NULL'
            rows=self.db.execute("""SELECT r.request_id,r.state,"""+attempt_field+""",
                MAX(r.reserved,COALESCE(n.cost_micro,0)),r.provider
                FROM spend_requests r JOIN project_owners p ON p.project=r.project AND p.owner=r.owner
                LEFT JOIN grok_native_usage n ON n.owner=r.owner AND n.request_id=r.request_id
                """+attempt_join+"""
                WHERE r.project=? AND r.request_id>? AND r.state IN ('dispatched','unknown')
                ORDER BY r.request_id LIMIT ?""",(project,after,limit+1)).fetchall()
        else:
            raise ValueError('Unknown recovery category')
        def convert(row):
            item={'id':row[0],'state':row[1],'action':'operator_review_required'}
            if kind in ('writes','spend'):
                item['attempt_state']=row[2] or 'not_recorded'
            if kind=='spend':
                item.update(held_micro_usd=row[3],provider=row[4])
            return item
        return {'project':project,'kind':kind,'observed_at':now,'read_only':True,**page(rows,limit,convert)}


def render(snapshot):
    """Static local HTML report of one already-authorized dashboard snapshot."""
    def e(value): return escape(str(value),quote=True)
    def usd(value):
        whole,fraction=divmod(value,1000000)
        return f'USD {whole:,}.{fraction:06d}'
    tasks=snapshot['tasks']
    total=tasks['total']
    verified=tasks['verified']
    progress=f'{verified} of {total} verified'
    status=''.join(f'<li><strong>{e(k.title())}</strong> {e(v)}</li>' for k,v in tasks['counts'].items())
    rows=''.join(f'<tr><td>{e(r["task"])}</td><td>{e(r["status"])}</td><td>{e(r["agent"] or "Unassigned")}</td></tr>'
                 for r in tasks['items'])
    recovery=''.join(f'<li>{e(k.title())}: {e(v)}</li>' for k,v in snapshot['recovery'].items())
    finance=snapshot['finance']
    money=('<p>Finance visibility has not been granted.</p>' if finance is None else
           f'<p><strong>{e(usd(finance["held_micro_usd"]))}</strong> held</p>'
           f'<p>{e(usd(finance["settled_micro_usd"]))} settled</p>'
           '<p>Project-only figures; not the owner-wide spending ceiling or provider invoice.</p>')
    note=('More tasks available via the authenticated dashboard cursor.' if tasks['next_cursor'] else 'End of task page.')
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>DevRelay project dashboard</title><style>
:root{{color-scheme:light dark;font:16px system-ui;--line:#8885}}
body{{max-width:980px;margin:auto;padding:24px}}h1{{font-size:1.8rem}}h2{{font-size:1.15rem}}
section{{border:1px solid var(--line);border-radius:12px;padding:18px;margin:12px 0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}}
ul{{padding-left:20px}}li{{margin:8px 0}}table{{width:100%;border-collapse:collapse;text-align:left}}
th,td{{padding:10px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}}
progress{{width:100%}}small{{opacity:.8}}.table{{overflow-x:auto}}
</style></head><body><header><small>DEVRELAY / READ-ONLY LOCAL REPORT</small>
<h1>{e(snapshot['project'])}</h1><p>Snapshot at UTC epoch {e(snapshot['observed_at'])}. Refresh through the authenticated service.</p></header>
<section><h2>Task progress</h2><p>{e(progress)}</p><progress value="{e(verified)}" max="{e(max(1,total))}" aria-label="Verified tasks"></progress><ul>{status}</ul></section>
<div class="grid"><section><h2>Recovery holds</h2><ul>{recovery}</ul><p>Operator review required. No automatic retries or releases.</p></section>
<section><h2>Project spending</h2>{money}</section></div>
<section><h2>Tasks</h2><div class="table"><table><thead><tr><th>Task</th><th>Status</th><th>Agent</th></tr></thead><tbody>{rows}</tbody></table></div><p>{e(note)}</p></section>
<footer><small>Local data only. No live provider or execution acceptance implied.</small></footer></body></html>'''
