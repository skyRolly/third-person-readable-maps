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
    match = re.fullmatch(r'''((?:[A-Za-z_][A-Za-z0-9_-]*)|(?:"(?:[^"\\]|\\.)*")|(?:'(?:[^']|'')*')):\s*(.*)''', text)
    if not match:
        raise ValueError('unsupported YAML mapping entry')
    key = scalar(match.group(1))
    if not isinstance(key, str):
        raise ValueError('mapping key must be a string')
    return key, match.group(2)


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
    for line in text.splitlines():
        if '\t' in line[:len(line) - len(line.lstrip())]:
            raise ValueError('tab indentation is unsupported')
        line = without_comment(line)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(' '))
        value = line[indent:]
        if value.startswith('- '):
            tokens.append((indent, '-'))
            tokens.append((indent + 2, value[2:]))
        else:
            tokens.append((indent, value))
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
                lines = []
                if index < len(tokens) and tokens[index][0] > indent:
                    base = tokens[index][0]
                    while index < len(tokens) and tokens[index][0] > indent:
                        level, line = tokens[index]
                        if level < base:
                            raise ValueError('invalid block scalar indentation')
                        lines.append(' ' * (level - base) + line)
                        index += 1
                result[key] = '\n'.join(lines) + '\n'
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
