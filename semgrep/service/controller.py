import json
import logging
import os
import queue
import signal
import subprocess
import tempfile
import threading
import uuid
from contextlib import suppress
from dataclasses import dataclass
from threading import RLock
from typing import Iterable

import pylspclient
import pylspclient.lsp_pydantic_strcuts
from assemblyline.common.exceptions import RecoverableError
from assemblyline.common.identify_defaults import type_to_extension

from .helpers import configure_yaml

configure_yaml()

# Based on https://semgrep.dev/docs/writing-rules/rule-syntax#language-extensions-and-languages-key-values
# and AL language recognition from https://github.com/CybercentreCanada/assemblyline-base/tree/master/assemblyline/common
# The default mapping misses some supported languages, so we need to add them manually
LANGUAGE_TO_EXT = {
    **type_to_extension,
    "code/go": ".go",
    "text/json": ".json",
    "code/lisp": ".lisp",
    "code/rust": ".rs",
    "code/xml": ".xml",
}

# Language types not supported by AL:
# c++
# cairo
# clojure
# Dart
# Elixir
# Dockerfile
# Jsonnet
# Kotlin
# Julia
# Lua
# OCaml
# R
# Scala
# Scheme
# Solidity
# Swift
# Terraform
# TypeScript
# YAML


class UnsupportedLanguageError(ValueError):
    pass


class SemgrepError(Exception):
    pass


class SemgrepTimeoutError(SemgrepError, TimeoutError):
    pass


@dataclass(frozen=True)
class Engine:
    binary: str
    name: str
    cli_prefix: tuple[str, ...]
    cli_config: tuple[str, ...]


SEMGREP = Engine(
    binary="semgrep",
    name="Semgrep™ OSS",
    cli_prefix=(),
    cli_config=(
        "--metrics=off",
        "--quiet",
        "--error",
        "--no-autofix",
        "--no-git-ignore",
        "--disable-version-check",
        "--disable-nosem",
        "--json",
    ),
)
OPENGREP = Engine(
    binary="opengrep",
    name="Opengrep",
    cli_prefix=("scan",),
    cli_config=(
        "--quiet",
        "--error",
        "--no-autofix",
        "--no-git-ignore",
        "--disable-version-check",
        "--disable-nosem",
        "--json",
    ),
)


def engine_from_config(config: dict) -> Engine:
    return OPENGREP if config.get("USE_OPENGREP", False) else SEMGREP


class SemgrepScanController:
    LINE_START = 1

    def __init__(
        self,
        logger: logging.Logger = None,
        rules_dir: str = None,
        engine: Engine = SEMGREP,
    ):
        self.engine = engine
        self._active_rules = []
        self._active_rules_prefix = ""
        self._semgrep_config = {}
        self._lock = RLock()
        self._ready = False
        self.last_results = {}
        self.error_info = None
        self.version = ""
        self.cli_timeout = 60
        self._rules_dir = rules_dir
        self._working_file = ""

        self.workspace = tempfile.TemporaryDirectory("semgrep_workspace")

        if logger:
            self.log = logger.getChild(self.__class__.__name__.lower())
        else:
            self.log = logging.getLogger(__name__)

    @property
    def NAME(self):
        return self.engine.name

    @property
    def ready(self):
        return self._ready

    def set_config(self, key: str, value: str):
        self._semgrep_config[key] = value

    def _prepare_file_with_extension(
        self, file_path: str, file_type: str, unique: bool = False
    ) -> str:
        ext = LANGUAGE_TO_EXT.get(file_type, None)
        if not ext:
            # yeah, with languages we have an extension for we would just try;
            # without it doesn't make sense at all
            raise UnsupportedLanguageError(f"Language {file_type} not supported by semgrep")

        # AL likes to clear the whole tmp directory
        os.makedirs(self.workspace.name, exist_ok=True)

        # semgrep LSP relies heavily on the extension to determine the language
        # semgrep scan can use extension or the language command line option
        # so creating a link with the correct extension
        # note: symlinks are ignored by semgrep LSP
        if os.path.exists(self._working_file):
            os.remove(self._working_file)
        # LSP: stale diagnostics from an earlier scan of the same file must not match
        prefix = f"{uuid.uuid4().hex[:8]}_" if unique else ""
        self._working_file = f"{self.workspace.name}/{prefix}{os.path.basename(file_path)}{ext}"
        os.link(file_path, self._working_file)

    def load_rules(self, rule_paths: list[str], rule_id_prefix: str):
        new_rules = []
        for rule_path in rule_paths:
            new_rules.append("--config")
            new_rules.append(rule_path)
        with self._lock:
            self._active_rules = new_rules
            self._active_rules_prefix = rule_id_prefix
            self._ready = True

    def _execute_semgrep(self, file_path: str) -> dict:
        cmd = [self.engine.binary, *self.engine.cli_prefix, *self.engine.cli_config]
        for option, value in self._semgrep_config.items():
            cmd.append(f"--{option}")
            cmd.append(value)

        try:
            with self._lock:
                result = subprocess.run(
                    cmd + self._active_rules + [file_path],
                    capture_output=True,
                    text=True,
                    timeout=self.cli_timeout,
                )
                rules_prefix = self._active_rules_prefix
        except subprocess.TimeoutExpired as e:
            self.log.error("Semgrep command timed out: %s", e)
            raise SemgrepTimeoutError("Semgrep command timed out") from e

        self.log.debug("Semgrep result: %s", result.stdout)

        # Something was found
        if result.returncode == 1:
            return json.loads(result.stdout), rules_prefix
        elif result.returncode == 0:
            return {}, None
        else:
            self.error_info = result.stderr
            self.log.error(
                "Error running semgrep (%d) %s \n %s",
                result.returncode,
                result.stdout,
                result.stderr,
            )
            raise SemgrepError(
                f"Error {result.returncode} running semgrep: {result.stdout[:250]}, {result.stderr[:250]}"
            )

    def process_file(self, file_path: str, file_type: str) -> Iterable[dict]:
        self._prepare_file_with_extension(file_path, file_type)
        results, rule_prefix = self._execute_semgrep(self._working_file)
        self.last_results = results
        self.version = results.get("version", "") + " scan CLI"
        errors = results.get("errors", [])
        if errors:
            self.log.warning("Scanning returned some errors: %s", errors)
        if res_list := results.get("results", []):
            for result in res_list:
                result["check_id"] = result["check_id"][len(rule_prefix) :]
                yield result

    def cleanup(self):
        if self._working_file:
            with suppress(Exception):
                os.remove(self._working_file)
            self._working_file = ""

    def stop(self):
        pass

    def can_handle_file(self, file_path: str, file_type: str) -> bool:
        ext = LANGUAGE_TO_EXT.get(file_type, None)
        if not ext:
            # yeah, with languages we have an extension for we would just try;
            # without it doesn't make sense at all
            return False
        return True


class LSPSemgrepClient(pylspclient.LspClient):
    def didClose(self, uri):
        self.lsp_endpoint.send_notification(
            "textDocument/didClose",
            textDocument=pylspclient.lsp_pydantic_strcuts.TextDocumentIdentifier(uri=uri),
        )

    def didCreateFiles(self, uri):
        self.lsp_endpoint.send_notification(
            "workspace/didCreateFiles",
            files=[{"uri": uri}],
        )

    def refreshRules(self):
        self.lsp_endpoint.send_notification("semgrep/refreshRules")


class SemgrepLSPController(SemgrepScanController):
    LINE_START = 0
    SHUTDOWN_TIMEOUT = 5
    RESTART_ON_REFRESH_FILES = 100

    def _startup_values(self):
        self._is_initialized = False
        self.last_results = []
        self.error_info = None
        self._current_uri = ""
        self._was_timeout = False
        self._ready = False
        self._files_scanned = 0

        self._lock = RLock()
        self._diagnostic_cond = threading.Condition(self._lock)
        self._refresh_rules_cond = threading.Condition(self._lock)
        self._server_stderr = queue.Queue()
        self._server_stderr_thread = None
        self._server_process = None
        self.endpoint = None

    def __init__(
        self,
        logger: logging.Logger = None,
        rules_dir: str = None,
        engine: Engine = SEMGREP,
    ):
        super().__init__(logger, rules_dir, engine)
        self.client = None
        self.max_files = 5000
        self.max_rss_mb = 700
        self._startup_values()

    def _set_rules_refreshed(self, *_, **__):
        with self._refresh_rules_cond:
            self._ready = True
            self.log.info("Semgrep rules refreshed")
            self._refresh_rules_cond.notify_all()

    def _add_results(self, params):
        with self._diagnostic_cond:
            self.log.debug("Got results: %s", params)
            if self._current_uri != params["uri"]:
                return
            self.last_results.extend(params["diagnostics"])
            self._diagnostic_cond.notify()

    def _collect_server_stderr(self):
        process = self._server_process
        while line := process.stderr.readline():
            # self.log.debug("Semgrep stderr: %s", line)
            self._server_stderr.put(line.decode())
            if process.poll() is not None:
                # process terminated
                return

    def _initialize(self):
        os.makedirs(f"{os.environ['HOME']}/.semgrep/cache", exist_ok=True)
        self._server_process = subprocess.Popen(
            [self.engine.binary, "lsp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={**os.environ, "NO_COLOR": "true"},
            start_new_session=True,
        )

        if self._server_process.returncode is not None:
            self.log.error(
                "Failed to start semgrep lsp server %s, // %s",
                self._server_process.stdout.read(),
                self._server_process.stderr.read(),
            )
            raise RuntimeError("Failed to start semgrep lsp server")

        self.endpoint = pylspclient.LspEndpoint(
            pylspclient.JsonRpcEndpoint(self._server_process.stdin, self._server_process.stdout),
            notify_callbacks={
                "$/progress": lambda _: None,
                "semgrep/rulesRefreshed": self._set_rules_refreshed,
                "textDocument/publishDiagnostics": self._add_results,
            },
            method_callbacks={
                "window/workDoneProgress/create": lambda _: dict(token="be-ignored"),
            },
            timeout=10,
        )
        self.endpoint.daemon = True
        self.client = LSPSemgrepClient(self.endpoint)
        self._server_stderr_thread = threading.Thread(
            target=self._collect_server_stderr, daemon=True
        )
        self._server_stderr_thread.start()

        current_pid = os.getpid()
        server_init_data = self.client.initialize(
            processId=current_pid,
            rootPath=None,
            rootUri=None,
            initializationOptions={
                # "path": semgrep path
                "scan": {
                    "configuration": [
                        self._rules_dir,
                    ],
                    "jobs": 1,
                    "exclude": [],
                    "include": [],
                    "maxMemory": int(self._semgrep_config.get("max-memory")),
                    "maxTargetBytes": int(self._semgrep_config.get("max-target-bytes")),
                    "timeout": int(self._semgrep_config.get("timeout")),
                    "timeoutThreshold": int(self._semgrep_config.get("timeout-threshold")),
                    "onlyGitDirty": False,
                    "pro_intrafile": False,
                    "ci": False,
                },
                "doHover": False,
                "metrics": {"enabled": False},
                "trace": False,
            },
            capabilities={
                "codeActionProvider": False,
                "executeCommandProvider": {"commands": ["semgrep/ignore"]},
                "hoverProvider": False,
                "textDocumentSync": {"change": 2, "openClose": True, "save": True},
                "workspace": {},
                # {
                #     # "workspaceFolders": {"changeNotifications": True, "supported": True},
                #     "fileOperations": {
                #         "didCreate": {"filters": [{"pattern": {"glob": "**/*"}}]},
                #         "didDelete": {"filters": [{"pattern": {"glob": "**/*"}}]},
                #     },
                # },
            },
            trace=None,
            workspaceFolders=[
                {
                    "uri": f"file://{self.workspace.name}",
                    "name": "semgrep_workspace",
                }
            ],
        )
        self.version = server_init_data["serverInfo"]["version"] + " LSP"

        # Clean up from the initial messages
        while not self._server_stderr.empty():
            self._server_stderr.get()
            self._server_stderr.task_done()

    def _drain_server_stderr(self) -> str:
        lines = []
        while not self._server_stderr.empty():
            lines.append(self._server_stderr.get())
            self._server_stderr.task_done()
        return "".join(lines)

    def _kill_server(self, grace: float):
        # Engine launchers may leave a child behind, so the whole process group is killed
        process = self._server_process
        if process is None:
            return
        with suppress(Exception):
            self.endpoint.stop()
        with suppress(subprocess.TimeoutExpired):
            process.wait(grace)
        with suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        for thread in (self.endpoint, self._server_stderr_thread):
            if thread and thread.is_alive():
                thread.join(2)
        for stream in (process.stdin, process.stdout, process.stderr):
            with suppress(Exception):
                stream.close()

    def _shutdown(self):
        if self._server_process is None:
            return
        self.log.info("Shutting down semgrep lsp server")
        if self._server_process.poll() is None:
            with suppress(Exception):
                self.client.exit()
            with suppress(Exception):
                self.client.shutdown()
        self._kill_server(self.SHUTDOWN_TIMEOUT)

    def _reload_server(self):
        self._shutdown()
        self.log.info("Resetting state for engine lsp server")
        self._startup_values()
        self.load_rules([], "")

    def load_rules(self, _: list[str], __: str):
        if self._is_initialized and self._files_scanned > self.RESTART_ON_REFRESH_FILES:
            # A refresh makes the server republish diagnostics for every cached file
            self.log.info("Restarting engine lsp server to apply new rules")
            self._reload_server()
            return

        with self._refresh_rules_cond:
            if not self._is_initialized:
                try:
                    self._initialize()
                    self.client.initialized()
                    self._is_initialized = True
                except:
                    self._kill_server(grace=0)
                    self.log.error("stderr: %s", self._drain_server_stderr())
                    raise

            self._ready = False
            self.client.refreshRules()
            if not self._refresh_rules_cond.wait(self.cli_timeout):
                raise TimeoutError("Semgrep LSP did not refreshed rules on time")

    def wait_for_ready(self):
        with self._refresh_rules_cond:
            if not self._ready and not self._refresh_rules_cond.wait(self.cli_timeout):
                raise TimeoutError("Semgrep LSP wasn't ready on time")

    def _server_rss_mb(self) -> float:
        group = self._server_process.pid
        total_kb = 0
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            with suppress(OSError, ValueError, IndexError):
                with open(f"{entry.path}/stat") as f:
                    if int(f.read().rsplit(")", 1)[1].split()[2]) != group:
                        continue
                with open(f"{entry.path}/status") as f:
                    for line in f:
                        if line.startswith("VmRSS:"):
                            total_kb += int(line.split()[1])
        return total_kb / 1024

    def _limits_exceeded(self) -> bool:
        # The server caches results of every scanned path and never evicts them
        if self.max_files and self._files_scanned >= self.max_files:
            self.log.info("Recycling engine lsp server after %d files", self._files_scanned)
            return True
        if self.max_rss_mb and (rss := self._server_rss_mb()) >= self.max_rss_mb:
            self.log.info("Recycling engine lsp server using %.0f MB", rss)
            return True
        return False

    def process_file(self, file_path: str, file_type: str, retry: bool = False) -> Iterable[dict]:
        self.wait_for_ready()

        try:
            with self._diagnostic_cond:
                if not self._ready:
                    raise RecoverableError("Refreshing rules interrupted the scan")

                self.last_results = []
                self._prepare_file_with_extension(file_path, file_type, unique=True)
                self._current_uri = f"file://{self._working_file}"
                self._files_scanned += 1

                self.client.didCreateFiles(self._current_uri)
                self.client.didOpen(
                    pylspclient.lsp_pydantic_strcuts.TextDocumentItem(
                        uri=self._current_uri,
                        languageId="c",  # ignored by semgrep LSP
                        version=1,
                        text="",
                    )
                )

                if not self._diagnostic_cond.wait(self.cli_timeout):
                    self._was_timeout = True
                    raise SemgrepTimeoutError("Semgrep LSP did not respond in time")

                self.client.didClose(self._current_uri)

                for result in self.last_results:
                    yield {
                        "check_id": result["code"],
                        "start": result["range"]["start"],
                        "end": result["range"]["end"],
                        "extra": {
                            "severity": result["severity"],
                            "message": result["message"],
                        },
                    }
        except TimeoutError:
            if retry:
                # It looks like Semgrep LSP has regular timeouts,
                # and a single retry usually helps
                self.log.warning("Single timeout of the LSP server, retrying")
                self._reload_server()
                yield from self.process_file(file_path, file_type, False)
            else:
                raise

        stderr = []
        is_error = False
        while not self._server_stderr.empty():
            line = self._server_stderr.get()
            if "exception" in line:
                is_error = True
            stderr.append(line)
            self._server_stderr.task_done()

        if is_error:
            self.log.error("Semgrep LSP reported an error: %s", "".join(stderr))
            raise SemgrepError("".join(stderr))

    def stop(self):
        with suppress(Exception):
            self._shutdown()
            self.log.info("Semgrep server stopped")

    def cleanup(self):
        super().cleanup()
        self._current_uri = ""

        if self._server_process is None:
            return

        server_running = self._server_process.poll() is None
        if not server_running:
            self.log.error("Semgrep server is not running any more")
            self._reload_server()
        elif self._was_timeout or self._limits_exceeded():
            self._reload_server()

    def can_handle_file(self, file_path: str, file_type: str) -> bool:
        if not super().can_handle_file(file_path, file_type):
            return False

        # Semgrep LSP has a hardcoded skipping minified files:
        # https://github.com/semgrep/semgrep/blob/611bdbd15026dfdd38fa30b93889925fa50e444e/src/osemgrep/language_server/server/User_settings.ml#L61
        # so if the file wouldn't pass this check, we can't process it with LSP
        # The logic bellow is based on the check done in Semgrep:
        # https://github.com/semgrep/semgrep/blob/611bdbd15026dfdd38fa30b93889925fa50e444e/src/targeting/Skip_target.ml#L51
        # and https://github.com/semgrep/semgrep/blob/611bdbd15026dfdd38fa30b93889925fa50e444e/src/targeting/Skip_target.ml#L79

        if os.stat(file_path).st_size <= 1000:
            return True

        with open(file_path, "rb") as f:
            first_block = f.read(4096)

        lines = 1.0
        whitespaces = 0.0
        other = 0.0
        for c in first_block:
            if c in b" \t\r":
                whitespaces += 1.0
            elif c in b"\n":
                lines += 1.0
                whitespaces += 1.0
            else:
                other += 1.0

        total = whitespaces + other

        if int(total) == 0:
            return True

        whitespaces_freq = whitespaces / total
        line_freq = lines / total

        # Constants from Semgrep checks
        if whitespaces_freq < 0.07:
            return False
        if line_freq < 0.001:
            return False

        return True
