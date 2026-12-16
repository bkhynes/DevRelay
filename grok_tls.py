"""Operator-only xAI fixed-origin adapter; no default live activation.

Native response cost is an observation, not an independent settlement receipt.
"""
import http.client
import json
import math
import re
import ssl
import time
from typing import NamedTuple

from admission import packet_key
from budget import amount
from wire_request import serialize

HOST = 'api.x.ai'
MAX_RESPONSE = 512 * 1024
MODEL = re.compile(r'grok-[A-Za-z0-9_.-]{1,90}')
TOKEN = re.compile(r'[A-Za-z0-9_.-]{16,512}')
RESPONSE_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}')


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate xAI JSON key')
        result[key] = value
    return result


def _integer(value, maximum=10**16):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError('Invalid xAI integer')
    return value


def _json(raw):
    if type(raw) is not bytes or len(raw) > MAX_RESPONSE:
        raise ValueError('Invalid xAI response size')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid JSON')))


class Price(NamedTuple):
    model: str
    input_ticks: int
    output_ticks: int
    input_long_ticks: int
    output_long_ticks: int
    observed_at: float

    def estimate_micro(self, input_upper, output_upper):
        """Conservative token estimate, not proof of a provider-enforced bound."""
        _integer(input_upper, 10**7)
        _integer(output_upper, 10**7)
        if not input_upper or not output_upper:
            raise ValueError('Positive token bounds required')
        for rate in (self.input_ticks,self.output_ticks,self.input_long_ticks,self.output_long_ticks):
            _integer(rate)
        if not self.input_ticks or not self.output_ticks:
            raise ValueError('Unconfirmed zero price')
        if type(self.observed_at) not in (int,float) or not 0 <= time.time()-self.observed_at <= 60:
            raise PermissionError('Stale pricing observation')
        ticks = input_upper*max(self.input_ticks,self.input_long_ticks)
        ticks += output_upper*max(self.output_ticks,self.output_long_ticks)
        return amount((ticks+9999)//10000, True)


def parse_price(data, model):
    if (not isinstance(model,str) or not MODEL.fullmatch(model) or
            not isinstance(data,dict) or data.get('id') != model or
            data.get('object') != 'model' or data.get('owned_by') != 'xai' or
            not isinstance(data.get('input_modalities'),list) or
            not isinstance(data.get('output_modalities'),list) or
            'text' not in data['input_modalities'] or 'text' not in data['output_modalities']):
        raise ValueError('Exact xAI text model required')
    # USD cents per 100 million tokens = 1e-10 USD per token.
    prompt = _integer(data.get('prompt_text_token_price'))
    completion = _integer(data.get('completion_text_token_price'))
    threshold = _integer(data.get('long_context_threshold'))
    long_prompt = _integer(data.get('prompt_text_token_price_long_context',0))
    long_completion = _integer(data.get('completion_text_token_price_long_context',0))
    if threshold and ('prompt_text_token_price_long_context' not in data or
                      'completion_text_token_price_long_context' not in data):
        raise ValueError('Incomplete long context pricing')
    if not prompt or not completion:
        raise ValueError('Unconfirmed zero price')
    return Price(model,prompt,completion,long_prompt,long_completion,time.time())


class Usage(NamedTuple):
    response_id: str
    model: str
    input_tokens: int
    output_tokens: int
    cost_ticks: int
    cost_micro_ceiling: int
    text: str


def parse_response(data, model, output_limit):
    if type(output_limit) is not int or not 1<=output_limit<=2000:
        raise ValueError('Exact output limit required')
    if (not isinstance(data,dict) or data.get('object') != 'response' or
            data.get('status') != 'completed' or data.get('model') != model or
            data.get('store') is not False or data.get('error') is not None or
            data.get('incomplete_details') is not None or data.get('tools') != [] or
            not isinstance(data.get('id'),str) or not RESPONSE_ID.fullmatch(data['id'])):
        raise ValueError('Unexpected xAI response')
    usage = data.get('usage')
    if not isinstance(usage,dict):
        raise ValueError('Native xAI usage required')
    i = _integer(usage.get('input_tokens'),10**7)
    o = _integer(usage.get('output_tokens'),10**7)
    if _integer(usage.get('total_tokens'),10**7) != i+o or o > output_limit:
        raise ValueError('Unexpected token usage')
    if (_integer(usage.get('num_server_side_tools_used')) != 0 or
            _integer(usage.get('num_sources_used')) != 0):
        raise ValueError('Unexpected external tool usage')
    ticks = _integer(usage.get('cost_in_usd_ticks'))
    blocks = data.get('output')
    if not isinstance(blocks,list) or not 1 <= len(blocks) <= 100:
        raise ValueError('Unexpected xAI output')
    texts=[]
    for block in blocks:
        if (not isinstance(block,dict) or block.get('type') != 'message' or
                block.get('role') != 'assistant' or block.get('status') != 'completed' or
                not isinstance(block.get('content'),list)):
            raise ValueError('Non-advisory output unsupported')
        for part in block['content']:
            if (not isinstance(part,dict) or part.get('type') != 'output_text' or
                    not isinstance(part.get('text'),str) or part.get('annotations',[]) != []):
                raise ValueError('Non-text or annotated output unsupported')
            texts.append(part['text'])
    text='\n'.join(texts)
    if not text.strip() or len(text.encode()) > 48000:
        raise ValueError('Invalid advisory text')
    return Usage(data['id'],model,i,o,ticks,amount((ticks+9999)//10000),text)


def _remaining(deadline):
    if type(deadline) not in (int,float) or not math.isfinite(deadline):
        raise ValueError('Invalid deadline')
    remaining=deadline-time.time()
    if not 0 < remaining <= 30:
        raise PermissionError('Expired or excessive xAI deadline')
    return remaining


def _request(method,path,headers,body,deadline):
    """Fixed direct HTTPS connection, no redirects, no retry or proxy fallback."""
    if not ((method=='GET' and re.fullmatch(r'/v1/language-models/grok-[A-Za-z0-9_.-]{1,90}',path)
             and body is None and set(headers)=={'authorization','accept'} and headers.get('accept')=='application/json')
            or (method=='POST' and path=='/v1/responses' and type(body) is bytes
                and len(body)<=65536 and set(headers)=={'authorization','content-type'}
                and headers.get('content-type')=='application/json')):
        raise PermissionError('Unapproved xAI request')
    auth=headers.get('authorization')
    if not isinstance(auth,str) or not auth.startswith('Bearer ') or not TOKEN.fullmatch(auth[7:]):
        raise ValueError('Protected xAI credential required')
    context=ssl.create_default_context()
    # Do not retain TLS session secrets through environment-driven key logging.
    if hasattr(context,'keylog_filename'):
        context.keylog_filename=None
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    conn=http.client.HTTPSConnection(HOST,443,timeout=_remaining(deadline),context=context)
    try:
        conn.request(method,path,body=body,headers=headers)
        _remaining(deadline)
        if conn.sock is not None:
            conn.sock.settimeout(_remaining(deadline))
        response=conn.getresponse()
        if response.status != 200:
            raise PermissionError('xAI request not accepted')
        if response.getheader('Content-Type','').split(';',1)[0].strip().lower() != 'application/json':
            raise ValueError('Unexpected xAI content type')
        if response.getheader('Content-Encoding','identity').lower() != 'identity':
            raise ValueError('Encoded xAI response unsupported')
        raw=response.read(MAX_RESPONSE+1)
        _remaining(deadline)
        return _json(raw)
    except (OSError,http.client.HTTPException):
        raise PermissionError('xAI request outcome uncertain') from None
    finally:
        conn.close()


def observe_price(model, credential, *, authorized=False):
    if authorized is not True:
        raise PermissionError('Explicit metadata access required')
    if not isinstance(model,str) or not MODEL.fullmatch(model) or not isinstance(credential,str) or not TOKEN.fullmatch(credential):
        raise ValueError('Exact model and protected credential required')
    data=_request('GET','/v1/language-models/'+model,
                  {'authorization':'Bearer '+credential,'accept':'application/json'},None,time.time()+15)
    return parse_price(data,model)


class GrokTLS:
    """One exact approved packet per instance; use only behind TransportGate.

    Construction never sends anything. Explicit activation is required in addition
    to the gate; deployment/live usage acceptance remains a separate operator step.
    """
    def __init__(self,packet,*,live_authorized=False,price=None,input_upper=None,output_upper=None):
        packet_key(packet)
        if packet['provider'] != 'grok' or not MODEL.fullmatch(packet['model']):
            raise ValueError('Exact Grok packet required')
        self._wire=serialize(packet)
        self._model=packet['model']
        self._limit=packet['max_output_tokens']
        self._price=price
        self._input_upper=input_upper
        self._output_upper=output_upper
        self._authorized=live_authorized is True
        self._used=False
        self.observation=None

    def validate_reservation(self,packet,reserved):
        if (not self._authorized or self._used or serialize(packet)!=self._wire or
                type(self._price) is not Price or self._price.model!=self._model or
                type(self._output_upper) is not int or self._output_upper<self._limit):
            raise PermissionError('Current exact model price and approved token bounds required')
        if self._price.estimate_micro(self._input_upper,self._output_upper)>reserved:
            raise PermissionError('Native price estimate exceeds approved reservation')

    def __call__(self,*,method,url,headers,body,deadline,allow_redirects):
        if (not self._authorized or self._used or type(self._price) is not Price or
                self._price.model!=self._model or type(self._output_upper) is not int or
                self._output_upper<self._limit):
            raise PermissionError('Live xAI adapter disabled, unpriced or already attempted')
        self._price.estimate_micro(self._input_upper,self._output_upper)
        auth=headers.get('authorization') if isinstance(headers,dict) else None
        expected=dict(self._wire.headers)
        expected['authorization']=auth
        if (method != self._wire.method or url != self._wire.url or body != self._wire.body or
                headers != expected or allow_redirects is not False or
                not isinstance(auth,str) or not auth.startswith('Bearer ') or not TOKEN.fullmatch(auth[7:])):
            raise PermissionError('Exact xAI wire and credential required')
        _remaining(deadline)
        self._used=True
        data=_request('POST','/v1/responses',headers,body,deadline)
        self.observation=parse_response(data,self._model,self._limit)
        return 200
