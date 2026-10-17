#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 grommunio GmbH
"""Exercise the built PHP OIDC binding against an isolated, synthetic Zcore peer.

Run manually: python3 tests/php_oidc.py .libs/mapi.so
Requires PHP CLI and Python's standard library; no running mail services.
"""
import os
import pathlib
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading


if len(sys.argv) != 2:
    sys.exit('usage: php_oidc.py PATH-TO-MAPI.SO')
module = pathlib.Path(sys.argv[1]).resolve()

# The RPC call id is taken from the header so an appended call cannot silently rot this test.
calls = pathlib.Path(__file__).resolve().parent.parent / 'include' / 'gromox' / 'zcore_allcalls.hpp'
match = re.search(r'^EDEF\(logon_oidc,\s*(0x[0-9a-fA-F]+)\)', calls.read_text(), re.MULTILINE)
if match is None:
    sys.exit('logon_oidc call id not found in ' + str(calls))
call_id = int(match.group(1), 16)

# Binding behavior and argument handling.
script = r'''
<?php
function verify($ok, $why) {
    if (!$ok) {
        throw new Exception($why);
    }
}
$f = new ReflectionFunction('mapi_logon_oidc');
verify($f->getNumberOfRequiredParameters() === 2 && $f->getNumberOfParameters() === 3, 'API arity');
verify($f->getParameters()[2]->isPassedByReference(), 'canonical identity output by reference');
if (PHP_VERSION_ID >= 80200) {
    verify(count($f->getParameters()[0]->getAttributes('SensitiveParameter')) === 1, 'token redacted in traces');
}
foreach (['', "bad\0token", str_repeat('x', 65537)] as $token) {
    $canonical = 'stale';
    verify(mapi_logon_oidc($token, '', $canonical) === false && $canonical === '', 'invalid token rejected locally');
}
foreach (["alice\0@example.test", str_repeat('x', 320)] as $user) {
    $canonical = 'stale';
    verify(mapi_logon_oidc('test.access.token', $user, $canonical) === false && $canonical === '', 'invalid username rejected locally');
}
$canonical = null;
$session = mapi_logon_oidc('test.access.token', '', $canonical);
verify(is_resource($session) && $canonical === 'alice@example.test', 'empty hint canonical RPC response');
$session = mapi_logon_oidc('test.access.token', 'ALICE@EXAMPLE.TEST', $canonical);
verify(is_resource($session) && $canonical === 'alice@example.test', 'case-insensitive hint RPC request');
$session = mapi_logon_oidc('test.access.token', 'alice@example.test');
verify(is_resource($session), 'optional canonical output');
$token = 'test.access.token';
$session = mapi_logon_oidc($token, '', $token);
verify(is_resource($session) && $token === 'alice@example.test', 'output safely aliases token input');
$canonical = 'stale';
verify(mapi_logon_oidc('denied.access.token', '', $canonical) === false && $canonical === '', 'RPC auth failure clears identity');
echo "PHP OIDC binding/RPC checks passed\n";
'''
# Synthetic RPC peer: assert wire framing without a running Zcore service.
errors = []
with tempfile.TemporaryDirectory(prefix='gromox-oidc-php-test-') as tmp:
    path = os.path.join(tmp, 'zcore.sock')
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen()
    listener.settimeout(15)

    def receive(conn, size):
        out = b''
        while len(out) < size:
            part = conn.recv(size - len(out))
            if not part:
                raise RuntimeError('short RPC request')
            out += part
        return out

    def serve():
        try:
            for i in range(5):
                with listener.accept()[0] as conn:
                    conn.settimeout(3)
                    size = struct.unpack('<I', receive(conn, 4))[0]
                    if size > 70000:
                        raise RuntimeError('oversize fixture request')
                    data = receive(conn, size)
                    if data[0] != call_id:
                        raise RuntimeError('incorrect RPC call ID')
                    fields = data[1:].split(b'\0')
                    if len(fields) != 4 or fields[-1]:
                        raise RuntimeError('incorrect RPC field framing')
                    expected_token = b'denied.access.token' if i == 4 else b'test.access.token'
                    expected_user = [b'', b'ALICE@EXAMPLE.TEST', b'alice@example.test', b'', b''][i]
                    if fields[:2] != [expected_token, expected_user]:
                        raise RuntimeError('incorrect RPC token/identity ordering')
                    if i == 4:
                        body = struct.pack('<I', 0x80040111)
                    else:
                        body = struct.pack('<I', 0) + bytes(range(16)) + b'alice@example.test\0'
                    conn.sendall(b'\0' + struct.pack('<I', len(body)) + body)
        except Exception as error:
            errors.append(str(error))

    # Run PHP against the fixture and wait for its bounded worker to finish.
    thread = threading.Thread(target=serve)
    thread.start()
    source = os.path.join(tmp, 'test.php')
    pathlib.Path(source).write_text(script.lstrip())
    try:
        result = subprocess.run(
            ['php', '-n', '-d', 'extension=' + str(module),
             '-d', 'mapi.zcore_socket=' + path, source],
            text=True, capture_output=True, timeout=20,
        )
        print(result.stdout, end='')
        if result.returncode:
            print(result.stderr, end='')
    finally:
        thread.join(16)
        listener.close()
    if thread.is_alive() or errors:
        raise RuntimeError('fixture server failed: ' + str(errors))
    sys.exit(result.returncode)
