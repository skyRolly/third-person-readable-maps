"""Parse the deliberately small YAML subset used by the checked CI workflow.

This guard is fail-closed: aliases, merge keys, tags, duplicate keys, flow maps,
tab indentation and unsupported scalar spellings require an explicit review.
Quoted mapping keys are decoded before controls are inspected. This is not a
general-purpose YAML loader and does not execute constructors or expressions.
"""
import json
import re


def scalar(value):
    value = value.strip()
    if value.startswith("'"):
        if not value.endswith("'") or "'" in value[1:-1].replace("''", ''):
            raise ValueError('unsupported single-quoted YAML scalar')
        return value[1:-1].replace("''", "'")
    if value.startswith('"'):
        result = json.loads(value)
        if not isinstance(result, str):
            raise ValueError('unsupported quoted scalar')
        return result
    if value in ('true', 'false'):
        return value == 'true'
    if value in ('null', '~'):
        return None
    if re.fullmatch(r'[0-9]+', value):
        return int(value)
    if value.startswith('['):
        if not value.endswith(']'):
            raise ValueError('unclosed flow sequence')
        return [scalar(part) for part in value[1:-1].split(',')] if value[1:-1].strip() else []
    if not value or value[0] in '&*!{>|' or any(char in value for char in '\r\n'):
        raise ValueError('unsupported YAML scalar')
    return value


def mapping_pair(text):
    match = re.fullmatch(r'''((?:[A-Za-z_][A-Za-z0-9_-]*)|(?:"(?:[^"\\]|\\.)*")|(?:'(?:[^']|'')*')):(?:[ \t]+(.*)|$)''', text)
    if not match:
        raise ValueError('unsupported YAML mapping entry')
    key = scalar(match.group(1))
    if not isinstance(key, str):
        raise ValueError('mapping key must be a string')
    return key, match.group(2) or ''


def without_comment(line):
    # A quote begins a quoted scalar only at its key/value boundary. Quotes
    # inside an Actions expression are plain YAML scalar characters.
    quoted = None
    escaped = False
    for index, char in enumerate(line):
        if quoted:
            if quoted == '"' and char == '\\' and not escaped:
                escaped = True
                continue
            if char == quoted and not escaped:
                quoted = None
            escaped = False
        elif char in "'\"" and (index == 0 or line[index - 1] in ' :['):
            quoted = char
        elif char == '#' and (index == 0 or line[index - 1].isspace()):
            return line[:index].rstrip()
    return line.rstrip()


def parse_workflow(text):
    tokens = []
    literals = {}
    raw_lines = text.splitlines()
    cursor = 0
    while cursor < len(raw_lines):
        line = raw_lines[cursor]
        cursor += 1
        if '\t' in line[:len(line) - len(line.lstrip())]:
            raise ValueError('tab indentation is unsupported')
        line = without_comment(line)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(' '))
        value = line[indent:]
        if value.startswith('- '):
            tokens.append((indent, '-'))
            indent += 2
            value = value[2:]
        tokens.append((indent, value))
        if mapping_pair(value)[1] == '|':
            # Literal block content is data. Do not interpret its comments,
            # quotes, list prefixes or trailing spaces as YAML structure.
            block_lines = []
            base = None
            while cursor < len(raw_lines):
                raw = raw_lines[cursor]
                level = len(raw) - len(raw.lstrip(' '))
                if raw.strip() and level <= indent:
                    break
                if raw.strip():
                    if '\t' in raw[:len(raw) - len(raw.lstrip())]:
                        raise ValueError('tab indentation is unsupported')
                    if base is None:
                        base = level
                    if level < base:
                        raise ValueError('invalid block scalar indentation')
                    block_lines.append(raw[base:])
                else:
                    block_lines.append('')
                cursor += 1
            while block_lines and block_lines[-1] == '':
                block_lines.pop()
            literals[len(tokens) - 1] = '\n'.join(block_lines) + ('\n' if block_lines else '')
    index = 0

    def block(indent):
        nonlocal index
        if index >= len(tokens) or tokens[index][0] != indent:
            raise ValueError('invalid YAML indentation')
        sequence = tokens[index][1] == '-'
        result = [] if sequence else {}
        while index < len(tokens) and tokens[index][0] == indent:
            value = tokens[index][1]
            index += 1
            if sequence:
                if value != '-' or index == len(tokens) or tokens[index][0] <= indent:
                    raise ValueError('unsupported YAML sequence item')
                result.append(block(tokens[index][0]))
                continue
            if value == '-':
                raise ValueError('mixed YAML mapping and sequence')
            key, tail = mapping_pair(value)
            if key in result:
                raise ValueError('duplicate YAML mapping key: ' + key)
            if tail == '|':
                result[key] = literals[index - 1]
            elif tail:
                result[key] = scalar(tail)
            elif index < len(tokens) and tokens[index][0] > indent:
                result[key] = block(tokens[index][0])
            else:
                result[key] = None
        return result

    result = block(0)
    if index != len(tokens) or not isinstance(result, dict):
        raise ValueError('unsupported YAML document structure')
    return result


def require_two_platform_build(build):
    """The bounded matrix cannot hide an OS with include/exclude or runs-on."""
    if (build.get('runs-on') != '${{ matrix.os }}' or
            set(build.get('strategy', {}).get('matrix', {})) != {'os'} or
            build['strategy']['matrix']['os'] != ['ubuntu-latest', 'windows-latest'] or
            'if' in build or 'continue-on-error' in build):
        raise ValueError('required Linux and Windows build matrix changed')
