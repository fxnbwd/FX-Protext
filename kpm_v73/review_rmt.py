"""Compare a check-rmt.sh snapshot on stdin with the observed B-slot profile.

Offline evidence only: never generate rules or make a loading decision.
"""
import re
import sys


EXPECTED = dict.fromkeys(
    ('modemst1', 'modemst2', 'fsg', 'fsc', 'oplusdycnvbk'),
    'u:object_r:vendor_modem_efs_partition_device:s0',
)
EXPECTED['oplusstanvbk_b'] = 'u:object_r:vendor_custom_ab_block_device:s0'
OTHER_SLOT = 'oplusstanvbk_a'
NON_ORDINARY = 0o100 | 0o1000 | 0o2000 | 0o10000000  # CREAT, TRUNC, APPEND, PATH


def parse(line):
    words = line.split()
    service = words[:1] == ['rmt_storage']
    row = {}
    for word in words[int(service):]:
        key, _, value = word.partition('=')
        if not key or not value or key in row:
            raise ValueError('malformed or duplicate field')
        row[key] = value
    if not row:
        raise ValueError('empty record')
    return service, row


def normal_flags(value):
    # fdinfo uses octal. Only current flags are observable, not open history.
    if not re.fullmatch(r'[0-7]{1,11}', value):
        return False
    flags = int(value, 8)
    return flags <= 0xffffffff and (flags & 3) == 2 and not (flags & NON_ORDINARY)


def review(lines):
    issues = set()
    candidates = {}
    seen = set()
    opened = set()
    headers = set()
    started = ended = False
    for line in lines:
        service, row = parse(line)
        kind = next(iter(row))
        if ended or (started and not service):
            raise ValueError('multiple or out-of-order snapshots')
        if not service and kind == 'candidate':
            name = row[kind]
            if name in seen or (name not in EXPECTED and name != OTHER_SLOT):
                raise ValueError('ambiguous candidate')
            seen.add(name)
            dev = row['dev']
            if dev == 'unavailable':
                continue
            if not re.fullmatch(r'[1-9][0-9]*:(0|[1-9][0-9]*)', dev) or dev in candidates.values():
                raise ValueError('ambiguous device')
            candidates[name] = dev
            if name == OTHER_SLOT:
                continue
            number = row.get('partition', '')
            if (row.get('partname_match') != 'yes' or not re.fullmatch('[1-9][0-9]{0,2}', number)
                    or int(number) > 255 or row.get('slot_match') != ('yes' if name.endswith('_b') else 'na')):
                issues.add('partition:' + name)
            if row.get('context') != EXPECTED[name] or row.get('context_match') != 'yes':
                issues.add('node_label:' + name)
        elif not service and row == {'rmt_storage': 'not_visible'}:
            issues.add('service_not_visible')
            ended = True
        elif not service:
            if kind in headers or seen:
                raise ValueError('duplicate or misplaced header')
            headers.add(kind)
            if kind == 'kernel':
                if row['slot'] != '_b':
                    issues.add('slot')
                if row['selinux'] != 'Enforcing':
                    issues.add('selinux')
            elif kind == 'reference':
                if row[kind] != '1.0.2-rmt' or row['reference_slot'] != '_b':
                    raise ValueError('unknown reference')
            elif kind == 'btf':
                if row[kind] != 'readable':
                    issues.add('btf_unavailable')
            else:
                raise ValueError('unexpected record')
        elif kind == 'domain':
            if started:
                raise ValueError('multiple service records')
            started = True
            if row[kind] != 'u:r:vendor_rmt_storage:s0' or row['domain_match'] != 'yes':
                issues.add('domain')
        elif not started:
            raise ValueError('missing service identity')
        elif kind == 'dev':
            name = row['partition_name']
            if name not in EXPECTED or candidates.get(name) != row[kind]:
                issues.add('unexpected_device')
                continue
            if row.get('context') != EXPECTED[name] or row.get('context_match') != 'yes':
                issues.add('fd_label:' + name)
            if row.get('access') != 'read-write' or not normal_flags(row.get('flags', '')):
                issues.add('fd_flags:' + name)
            opened.add(name)
        elif kind == 'candidate_fd':
            issues.add('fd_incomplete')
        elif kind == 'unmatched_block_fds':
            ended = True
            if row[kind] != '0':
                issues.add('unmatched_fds')
        else:
            raise ValueError('unexpected service record')

    if headers != {'kernel', 'reference', 'btf'} or OTHER_SLOT not in seen or not ended:
        issues.add('incomplete_snapshot')
    for name in EXPECTED.keys() - candidates.keys():
        issues.add('missing_node:' + name)
    for name in EXPECTED.keys() - opened:
        issues.add('missing_fd:' + name)
    return sorted(issues)


if __name__ == '__main__':
    print('radio_policy=unverified runtime=unverified embedded_boot=unverified')
    try:
        problems = review(sys.stdin)
    except (KeyError, ValueError) as error:
        print('snapshot=invalid reason=' + str(error))
        sys.exit(2)
    for problem in problems:
        print('issue=' + problem)
    print('snapshot=needs_review' if problems else 'snapshot=consistent')
    sys.exit(int(bool(problems)))
