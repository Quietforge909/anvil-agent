#!/usr/bin/python3
import json
import mmap
import os
import signal
import socket
import sys
import time


mode = os.environ["FAKE_LLAMA_MODE"]
socket_path = os.environ["FAKE_LLAMA_SOCKET"]
running = True
health_count = 0
inference_count = 0


def stop(_signal, _frame):
    global running
    if mode != "ignore_term":
        running = False


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)

if mode == "crash_before_bind":
    sys.exit(72)

if mode == "shared_anonymous":
    shared_anonymous = mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED,
                                 prot=mmap.PROT_READ | mmap.PROT_WRITE)
    shared_anonymous[0] = 1

listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
listener.bind(socket_path)
listener.listen(8)
listener.settimeout(0.01)
print("fixture-listening", flush=True)
print("fixture-started", file=sys.stderr, flush=True)


def send_json(connection, status, body):
    encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
    reason = "OK" if status == 200 else "Unavailable"
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(encoded)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    connection.sendall(head + encoded)


def send_empty(connection, status):
    reason = "No Content" if status == 204 else "Unavailable"
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    connection.sendall(head)


exit_code = 0
while running:
    try:
        connection, _ = listener.accept()
    except socket.timeout:
        continue
    except OSError:
        if running:
            raise
        break
    with connection:
        connection.settimeout(0.25)
        request = bytearray()
        while b"\r\n\r\n" not in request and len(request) <= 16384:
            try:
                chunk = connection.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            request.extend(chunk)
        if mode in ("vllm_ready", "vllm_history_tool") and request.startswith(b"GET /v1/models HTTP/1.1\r\n"):
            print("vllm-model-catalog-ready", file=sys.stderr, flush=True)
            send_json(connection, 200, {"object": "list", "data": [{"id": "fixture-model"}]})
        elif mode in ("vllm_ready", "vllm_history_tool") and request.startswith(b"GET /health HTTP/1.1\r\n"):
            send_empty(connection, 200)
        elif mode == "vllm_history_tool" and request.startswith(b"POST /v1/chat/completions HTTP/1.1\r\n"):
            event = {"id":"history-fixture", "model":"fixture-model", "system_fingerprint":"b1-fixture",
                     "choices":[{"index":0,"finish_reason":"tool_calls","delta":{"tool_calls":[{
                         "index":0,"id":"history-call","type":"function","function":{"name":"process.run","arguments":"{}"}}]}}],
                     "usage":{"prompt_tokens":20,"completion_tokens":5}}
            body = ("data: " + json.dumps(event) + "\n\ndata: [DONE]\n\n").encode()
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: "
                               + str(len(body)).encode() + b"\r\n\r\n" + body)
        elif request.startswith(b"GET /health HTTP/1.1\r\n"):
            health_count += 1
            if mode == "never_ready" or (health_count == 1 and mode != "ready"):
                print("health=503", file=sys.stderr, flush=True)
                send_json(
                    connection,
                    503,
                    {
                        "error": {
                            "code": 503,
                            "message": "Loading model",
                            "type": "unavailable_error",
                        }
                    },
                )
            else:
                print("health=200", file=sys.stderr, flush=True)
                send_json(connection, 200, {"status": "ok"})
                if mode == "crash_after_ready":
                    exit_code = 73
                    running = False
        elif mode == "stuck_inference" and request.startswith(
            b"POST /v1/chat/completions HTTP/1.1\r\n"
        ):
            time.sleep(0.15)
        elif mode in ("format_then_valid", "format_cleanup_stuck") and request.startswith(
            b"POST /v1/chat/completions HTTP/1.1\r\n"
        ):
            inference_count += 1
            if inference_count == 1:
                events = [{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"communication.send","arguments":"{"}}]}}]},
                          {"error":{"code":500,"message":"The model produced output that does not match the expected peg-native format","type":"server_error"}}]
                body = "".join("data: " + json.dumps(event) + "\n\n" for event in events).encode()
            else:
                event = {"id":"corrected","model":"fixture-model","system_fingerprint":"b1-fixture",
                         "choices":[{"index":0,"finish_reason":"stop","delta":{"content":"corrected"}}],
                         "usage":{"prompt_tokens":20,"completion_tokens":5}}
                body = ("data: " + json.dumps(event) + "\n\ndata: [DONE]\n\n").encode()
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: "
                               + str(len(body)).encode() + b"\r\n\r\n" + body)
        elif mode == "eof_inference" and request.startswith(
            b"POST /v1/chat/completions HTTP/1.1\r\n"
        ):
            pass
        elif mode in ("stuck_inference", "eof_inference", "format_then_valid", "format_cleanup_stuck") and request.startswith(
            b"DELETE /v1/stream?conv_id="
        ):
            send_empty(connection, 204)
        elif mode in ("stuck_inference", "format_cleanup_stuck") and request.startswith(
            b"GET /slots?fail_on_no_slot=1 HTTP/1.1\r\n"
        ):
            send_json(
                connection,
                503,
                {
                    "error": {
                        "code": 503,
                        "message": "No slot available",
                        "type": "unavailable_error",
                    }
                },
            )
        elif mode in ("eof_inference", "format_then_valid") and request.startswith(
            b"GET /slots?fail_on_no_slot=1 HTTP/1.1\r\n"
        ):
            send_json(connection, 200, [])
        else:
            send_json(connection, 404, {"error": "not found"})

listener.close()
print("fixture-stopped", file=sys.stderr, flush=True)
if mode == "crash_after_ready":
    time.sleep(0.05)
sys.exit(exit_code)
