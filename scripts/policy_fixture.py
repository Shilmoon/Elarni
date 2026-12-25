"""The policy group configuration and manifest that the Linux and Windows VPN acceptance checks give the core."""
import copy
import hashlib
import json


def policy_bundle(config, revision, target):
    """Return (configuration text, manifest) of one group of two members, both the first outbound, that takes target."""
    config = copy.deepcopy(config)
    members = [dict(copy.deepcopy(config['outbounds'][0]), tag=f'elarni-policy-s{slot}') for slot in (0, 1)]
    config['outbounds'] += [*members, {'tag': 'elarni-policy-block', 'protocol': 'blackhole', 'settings': {'response': {'type': 'none'}}}]
    config['routing'] = {
        'balancers': [{'tag': 'elarni-policy-g0', 'selector': ['elarni-exact:elarni-policy-block']}],
        'rules': [{'type': 'field', 'ip': [target], 'balancerTag': 'elarni-policy-g0', 'ruleTag': 'elarni-policy-r0'}],
    }
    config['elarniPolicy'] = {'version': 1, 'revision': revision, 'blockTag': 'elarni-policy-block'}
    text = json.dumps(config)
    return text, {
        'version': 1, 'revision': revision, 'configDigest': hashlib.sha256(text.encode('utf-8')).hexdigest(),
        'blockTag': 'elarni-policy-block', 'requiresDefaultProxy': True,
        'groups': [{'slot': 0, 'balancer': 'elarni-policy-g0', 'strategy': 'select', 'selected': 0,
            'members': [{'slot': slot, 'tag': f'elarni-policy-s{slot}', 'prepared': True} for slot in (0, 1)]}],
        'rules': [{'slot': 0, 'tags': ['elarni-policy-r0'], 'group': 0}],
        'owners': [{'tag': f'elarni-policy-s{slot}', 'group': 0, 'member': slot} for slot in (0, 1)],
    }
