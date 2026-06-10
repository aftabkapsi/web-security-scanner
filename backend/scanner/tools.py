import os
import shlex
import shutil
import threading
import subprocess
from pathlib import Path

# Dict mapping scan_id -> list of subprocess.Popen
_active_processes = {}
_lock = threading.Lock()

def register_process(scan_id, popen_obj):
    if not scan_id:
        return
    with _lock:
        if scan_id not in _active_processes:
            _active_processes[scan_id] = []
        _active_processes[scan_id].append(popen_obj)

def unregister_process(scan_id, popen_obj):
    if not scan_id:
        return
    with _lock:
        if scan_id in _active_processes:
            try:
                _active_processes[scan_id].remove(popen_obj)
                if not _active_processes[scan_id]:
                    del _active_processes[scan_id]
            except ValueError:
                pass

def cancel_active_scan(scan_id):
    with _lock:
        processes = _active_processes.pop(scan_id, [])
    for p in processes:
        try:
            p.terminate()
            p.wait(timeout=2)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass

def run_tracked_process(scan_id, command, timeout, cwd=None):
    p = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        cwd=cwd
    )
    register_process(scan_id, p)
    try:
        stdout, stderr = p.communicate(timeout=timeout)
        return p.returncode, stdout, stderr
    except subprocess.TimeoutExpired as exc:
        try:
            p.kill()
        except Exception:
            pass
        stdout, stderr = p.communicate()
        raise subprocess.TimeoutExpired(command, timeout, output=stdout, stderr=stderr) from exc
    finally:
        unregister_process(scan_id, p)


def resolve_command(env_var, command_names, extra_paths=None):
    configured = os.environ.get(env_var)
    if configured:
        return [part.strip("\"'") for part in shlex.split(configured, posix=False)]

    for command in command_names:
        found = shutil.which(command)
        if found:
            return [found]

    for path in extra_paths or []:
        candidate = Path(path)
        if candidate.exists():
            return [str(candidate)]

    return None


def command_status(name, env_var, command_names, extra_paths=None):
    command = resolve_command(env_var, command_names, extra_paths)
    return {
        "name": name,
        "available": command is not None,
        "command": " ".join(command) if command else None,
        "env_var": env_var,
    }

