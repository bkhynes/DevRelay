"""Durable bidirectional mailbox. Trusted local service layer, not an authentication server."""
import json
from bridge import ident

class Mailbox:
    def __init__(self, bridge):
        self.bridge = bridge
        bridge.db.executescript('''CREATE TABLE IF NOT EXISTS participants(project TEXT REFERENCES projects(id), agent TEXT, PRIMARY KEY(project,agent));
        CREATE TABLE IF NOT EXISTS messages(seq INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT, sender TEXT, recipient TEXT, id TEXT, kind TEXT, payload TEXT, UNIQUE(project,sender,id), FOREIGN KEY(project,sender) REFERENCES participants(project,agent), FOREIGN KEY(project,recipient) REFERENCES participants(project,agent));''')
    def grant(self, project, agent):
        # Owner/operator-only local method. Never expose as an agent tool.
        ident(project); ident(agent)
        with self.bridge.transaction():
            self.bridge.db.execute('INSERT INTO participants VALUES (?,?)', (project,agent))
    def send(self, project, actor, recipient, message_id, kind, payload):
        # actor must be derived from authenticated identity by future service layer.
        for v in (project,actor,recipient,message_id): ident(v)
        if actor == recipient: raise ValueError('Distinct recipient required')
        if kind not in ('assignment','question','reply','handback','review','blocker'): raise ValueError('Unknown message kind')
        if not isinstance(payload,dict): raise ValueError('Object payload required')
        raw = json.dumps(payload, sort_keys=True, allow_nan=False)
        if len(raw.encode()) > 24000: raise ValueError('Payload too large')
        with self.bridge.transaction():
            prior = self.bridge.db.execute('SELECT seq,recipient,kind,payload FROM messages WHERE project=? AND sender=? AND id=?',(project,actor,message_id)).fetchone()
            if prior:
                if prior[1:] != (recipient,kind,raw): raise ValueError('Conflicting replay')
                return prior[0]
            return self.bridge.db.execute('INSERT INTO messages(project,sender,recipient,id,kind,payload) VALUES (?,?,?,?,?,?)',(project,actor,recipient,message_id,kind,raw)).lastrowid
    def inbox(self, project, actor, after=0, limit=50):
        ident(project); ident(actor)
        if type(after) is not int or after < 0 or type(limit) is not int or not 1<=limit<=100: raise ValueError('Invalid cursor')
        if not self.bridge.db.execute('SELECT 1 FROM participants WHERE project=? AND agent=?',(project,actor)).fetchone(): raise PermissionError('Not a participant')
        return [dict(seq=s,sender=a,id=i,kind=k,payload=json.loads(p)) for s,a,i,k,p in self.bridge.db.execute('SELECT seq,sender,id,kind,payload FROM messages WHERE project=? AND recipient=? AND seq>? ORDER BY seq LIMIT ?',(project,actor,after,limit))]
