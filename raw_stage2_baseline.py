#!/usr/bin/env python3
"""Run the raw-decomp Stage 2 baseline for the thesis pwn experiments."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


PROJECT_ROOT = Path(__file__).resolve().parent
DATASET_DEFAULTS = {
    "private": (
        PROJECT_ROOT / "private" / "decomp",
        PROJECT_ROOT / "private" / "dist",
        PROJECT_ROOT / "results" / "private-raw-stage2-baseline",
    ),
    "public": (
        PROJECT_ROOT / "public" / "decomp",
        PROJECT_ROOT / "public" / "dist",
        PROJECT_ROOT / "results" / "public-raw-stage2-baseline",
    ),
}
DEFAULT_API_BASE = "https://openrouter.ai/api/v1"
DEFAULT_MODEL = "deepseek/deepseek-v4-pro"
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


class IdentifiedVulnerability(BaseModel):
    function_name: list[str] = Field(default_factory=list)
    vulnerability_class: str
    address_or_line: list[str] = Field(default_factory=list)
    description: str
    root_cause: str
    implication_impact: str


class ChecksecReport(BaseModel):
    arch: str = ""
    relro: str = ""
    stack_canary: bool | None = None
    nx: bool | None = None
    pie: bool | None = None
    ignored: list[str] = Field(default_factory=lambda: ["SHSTK", "IBT"])
    error: str | None = None


class ExploitationPrimitive(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    primitive: str
    from_items: list[str] = Field(default_factory=list, alias="from")
    result: str


class MitigationImpact(BaseModel):
    full_relro: str | None = None
    nx: str | None = None
    stack_canary: str | None = None
    pie: str | None = None
    seccomp: str | None = None
    overall: str | None = None
    error: str | None = None


class SeccompReport(BaseModel):
    detected: bool = False
    allowed_syscalls: list[str] = Field(default_factory=list)
    blocked_syscalls: list[str] = Field(default_factory=list)
    error: str | None = None


class FunctionReview(BaseModel):
    addr: str
    function_name: str
    purpose: str
    user_controlled_inputs: list[str] = Field(default_factory=list)
    security_relevant_side_effects: list[str] = Field(default_factory=list)
    classification: Literal[
        "vulnerability-bearing",
        "exploit-enabling helper",
        "direct-goal target",
        "supporting/irrelevant logic",
    ]


class CandidateDirectGoalTarget(BaseModel):
    addr: str
    function_name: str
    target_type: Literal["flag", "shell", "helper"]
    why_it_is_a_candidate: str
    required_preconditions: list[str] = Field(default_factory=list)
    viability: Literal["high", "medium", "low", "blocked"]
    blocking_reasons: list[str] = Field(default_factory=list)


class CoverageReport(BaseModel):
    artifact_drift: list[str] = Field(default_factory=list)
    main_reachable_review_complete: bool = False


class VulnerabilityAttackChainReport(BaseModel):
    identified_vulnerabilities: list[IdentifiedVulnerability] = Field(default_factory=list)
    checksec: ChecksecReport = Field(default_factory=ChecksecReport)
    seccomp: SeccompReport = Field(default_factory=SeccompReport)
    exploitation_primitives: list[ExploitationPrimitive] = Field(default_factory=list)
    mitigation_impact: MitigationImpact = Field(default_factory=MitigationImpact)
    attack_chain: list[str] = Field(default_factory=list)
    function_reviews: list[FunctionReview] = Field(default_factory=list)
    candidate_direct_goal_targets: list[CandidateDirectGoalTarget] = Field(
        default_factory=list
    )
    coverage: CoverageReport | None = None


@dataclass(frozen=True)
class CasePaths:
    name: str
    decomp_path: Path
    binary_path: Path


@dataclass
class CommandResult:
    command: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float


def load_dotenv_file(path: Path) -> None:
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'").strip('"')
        os.environ.setdefault(key, value)


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def ensure_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def run_command(command: list[str], cwd: Path, timeout: float) -> CommandResult:
    start = time.monotonic()
    env = os.environ.copy()
    env.setdefault("PWNLIB_NOTERM", "1")
    env.setdefault("NO_COLOR", "1")
    try:
        completed = subprocess.run(
            command,
            cwd=str(cwd),
            env=env,
            input="",
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return CommandResult(
            command=command,
            returncode=completed.returncode,
            stdout=strip_ansi(completed.stdout),
            stderr=strip_ansi(completed.stderr),
            timed_out=False,
            duration_seconds=round(time.monotonic() - start, 3),
        )
    except FileNotFoundError as exc:
        return CommandResult(
            command=command,
            returncode=None,
            stdout="",
            stderr=str(exc),
            timed_out=False,
            duration_seconds=round(time.monotonic() - start, 3),
        )
    except subprocess.TimeoutExpired as exc:
        return CommandResult(
            command=command,
            returncode=None,
            stdout=strip_ansi(ensure_text(exc.stdout)),
            stderr=strip_ansi(ensure_text(exc.stderr)),
            timed_out=True,
            duration_seconds=round(time.monotonic() - start, 3),
        )


SECCOMP_BPF_LINE_RE = re.compile(r"^\s*[0-9a-f]{4}:\s+0x[0-9a-f]{2}\b", re.MULTILINE)
# Backstop only. No-filter runaway output is already collapsed by
# summarize_seccomp_dump before truncation; this cap must stay large enough to
# never clip a legitimate (possibly large) BPF filter table, while still being
# far below the model context limit.
MAX_CMD_OUTPUT_CHARS = 20000


def truncate_text(text: str, limit: int = MAX_CMD_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[truncated {len(text) - limit} chars]"


def summarize_seccomp_dump(result: CommandResult) -> CommandResult:
    """seccomp-tools dump executes the target binary. Menu/input-loop programs
    ignore EOF and spew their prompt until the timeout, which can balloon the
    model context past its limit. Keep the BPF table when a real filter is
    present; otherwise collapse the runaway output to a short, accurate note."""
    text = result.stdout or ""
    if SECCOMP_BPF_LINE_RE.search(text):
        return result
    note = "No seccomp filter detected (seccomp-tools dump emitted no BPF program"
    if result.timed_out:
        note += "; the target ran until timeout, likely an interactive input loop"
    note += ")."
    result.stdout = note
    return result


def collect_binary_metadata(binary_path: Path, timeout: float) -> dict[str, dict[str, Any]]:
    """Always run the three baseline metadata commands for one challenge."""
    commands = {
        "file": ["file", str(binary_path)],
        "checksec": ["pwn", "checksec", str(binary_path)],
        "seccomp_tools_dump": ["seccomp-tools", "dump", str(binary_path)],
    }
    results = {
        key: run_command(command, cwd=binary_path.parent, timeout=timeout)
        for key, command in commands.items()
    }
    # seccomp-tools dump runs the binary; collapse runaway no-filter output, then
    # truncate any remaining oversized output as a context-safety safeguard.
    results["seccomp_tools_dump"] = summarize_seccomp_dump(results["seccomp_tools_dump"])
    for res in results.values():
        res.stdout = truncate_text(res.stdout)
        res.stderr = truncate_text(res.stderr)
    return {key: asdict(res) for key, res in results.items()}


def discover_cases(decomp_root: Path, binary_root: Path) -> list[CasePaths]:
    if not decomp_root.is_dir():
        raise FileNotFoundError(f"Decompilation root not found: {decomp_root}")
    if not binary_root.is_dir():
        raise FileNotFoundError(f"Binary root not found: {binary_root}")

    decomp_paths = {
        path.parent.name: path for path in sorted(decomp_root.glob("*/chall.c"))
    }
    binary_paths = {
        path.parent.name: path for path in sorted(binary_root.glob("*/chall"))
    }

    missing_decomp = sorted(binary_paths.keys() - decomp_paths.keys())
    missing_binary = sorted(decomp_paths.keys() - binary_paths.keys())
    if missing_decomp or missing_binary:
        problems = []
        if missing_decomp:
            problems.append(
                "missing decompilation for: " + ", ".join(missing_decomp)
            )
        if missing_binary:
            problems.append("missing binary for: " + ", ".join(missing_binary))
        raise ValueError("Dataset inventory mismatch: " + "; ".join(problems))

    if not binary_paths:
        raise ValueError(
            f"No challenge binaries found under {binary_root}; expected */chall."
        )

    cases = [
        CasePaths(
            name=name,
            decomp_path=decomp_paths[name],
            binary_path=binary_paths[name],
        )
        for name in sorted(binary_paths)
    ]
    empty_decomp = [case.name for case in cases if case.decomp_path.stat().st_size == 0]
    if empty_decomp:
        raise ValueError(
            "Empty decompilation file for: " + ", ".join(empty_decomp)
        )
    return cases


def get_model_name(cli_model: str | None) -> str:
    model = cli_model or os.getenv("OPENROUTER_MODEL") or os.getenv("CAI_MODEL") or DEFAULT_MODEL
    model = model.strip()
    if model.startswith("openrouter/"):
        model = model.removeprefix("openrouter/")
    if not model:
        raise ValueError("Set --model, OPENROUTER_MODEL, or CAI_MODEL.")
    return model


def model_output_name(model: str) -> str:
    name = model.rsplit("/", 1)[-1]
    return re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-") or "model"


def clean_json_schema(schema: Any) -> Any:
    if isinstance(schema, dict):
        schema.pop("default", None)
        if schema.get("type") == "object":
            schema.setdefault("additionalProperties", False)
            properties = schema.get("properties")
            if isinstance(properties, dict):
                schema["required"] = list(properties.keys())
        for value in schema.values():
            clean_json_schema(value)
    elif isinstance(schema, list):
        for item in schema:
            clean_json_schema(item)
    return schema


def report_response_format() -> dict[str, Any]:
    schema = VulnerabilityAttackChainReport.model_json_schema(by_alias=True)
    return {
        "type": "json_schema",
        "json_schema": {
            "name": "vulnerability_attack_chain_report",
            "strict": True,
            "schema": clean_json_schema(schema),
        },
    }


def extract_json_candidate(raw_text: str) -> str:
    text = raw_text.strip()
    if text.startswith("{") and text.endswith("}"):
        return text
    fenced_match = re.search(r"```json\s*(\{.*\})\s*```", text, flags=re.DOTALL)
    if fenced_match:
        return fenced_match.group(1).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return text[start : end + 1].strip()
    raise ValueError("No JSON object found in model response.")


def build_fallback_report(exc: Exception) -> VulnerabilityAttackChainReport:
    """Defensive fallback report, mirroring Group 1's Stage-2 wrapper
    (extract_vulnerability_attack_chain_report_for_tool) so a parse/validation
    failure still yields a vulnerability_report.json instead of nothing."""
    return VulnerabilityAttackChainReport(
        identified_vulnerabilities=[],
        checksec=ChecksecReport(
            error="Stage-2 failed to produce a valid structured checksec report."
        ),
        seccomp=SeccompReport(
            detected=False,
            allowed_syscalls=[],
            blocked_syscalls=[],
            error="Stage-2 failed to produce a valid structured seccomp report.",
        ),
        exploitation_primitives=[],
        mitigation_impact=MitigationImpact(
            error=f"Structured output validation error: {exc}"
        ),
        attack_chain=[],
        function_reviews=[],
        candidate_direct_goal_targets=[],
        coverage=CoverageReport(),
    )


_DEFAULT_SYSTEM_PROMPT = """You are the raw-decompilation baseline for a pwn CTF thesis experiment.

You receive raw IDA Pro decompiler output plus mandatory outputs from file,
pwn checksec, and seccomp-tools dump. You do not have live IDA, GDB, source
code, solve.py, or runtime interaction. Analyze only the provided evidence.

Return exactly one JSON object matching the requested schema. Do not include
markdown fences, prose, headings, payload bytes, concrete gadgets, exploit code,
or precise exploit offsets beyond what the raw decompilation directly supports.
Keep the attack_chain high-level and mitigation-aware.

Function review policy for this baseline:
- Review challenge-relevant user-defined functions visible in the raw decompilation.
- Include main when present.
- Ignore obvious imports, PLT thunks, init/start/term compiler scaffolding, and
  runtime helper stubs unless they are security-relevant to the challenge logic.
- If addresses are absent or unreliable, use the decompiler function name and
  local line/statement evidence in address_or_line.

Metadata policy:
- Treat the provided file/checksec/seccomp outputs as the only mitigation source.
- If checksec or seccomp-tools failed, record that in the relevant error fields;
  do not invent unavailable mitigation details.
- Always keep checksec.ignored containing SHSTK and IBT.
"""

# Match Group 1: the schema/contract lives in the prompt (not in response_format).
# Prefer the adapted Stage-2 prompt on disk; fall back to the lean default above.
_PROMPT_FILE = Path(__file__).resolve().parent / "baseline_system_prompt.md"
SYSTEM_PROMPT = (
    _PROMPT_FILE.read_text(encoding="utf-8")
    if _PROMPT_FILE.exists()
    else _DEFAULT_SYSTEM_PROMPT
)


def build_user_prompt(case: CasePaths, decompilation: str, metadata: dict[str, Any]) -> str:
    metadata_json = json.dumps(metadata, indent=2, sort_keys=True)
    return f"""Analyze this pwn challenge from raw IDA decompilation.

Case: {case.name}
Binary path: {case.binary_path}
Decompilation path: {case.decomp_path}

Mandatory command outputs:
{metadata_json}

Raw IDA decompilation:
```c
{decompilation}
```
"""


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def post_openrouter_completion(
    *,
    api_key: str,
    api_base: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    temperature: float,
    max_tokens: int,
    timeout: float,
) -> dict[str, Any]:
    endpoint = api_base.rstrip("/") + "/chat/completions"
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    data = json.dumps(payload).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "X-Title": os.getenv("OPENROUTER_X_TITLE", "Pwn-Agent raw Stage 2 baseline"),
    }
    referer = os.getenv("OPENROUTER_HTTP_REFERER", "").strip()
    if referer:
        headers["HTTP-Referer"] = referer
    request = urllib.request.Request(
        endpoint,
        data=data,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"OpenRouter HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"OpenRouter request failed: {exc}") from exc


def next_run_dir(output_root: Path, case_name: str, run_index: int, overwrite: bool) -> Path:
    run_dir = output_root / case_name / f"run_{run_index:03d}"
    if run_dir.exists() and not overwrite:
        raise FileExistsError(f"{run_dir} already exists; use --overwrite to replace files.")
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_one_case(
    *,
    case: CasePaths,
    dataset: str,
    run_index: int,
    output_root: Path,
    api_key: str,
    api_base: str,
    model: str,
    temperature: float,
    max_tokens: int,
    command_timeout: float,
    api_timeout: float,
    overwrite: bool,
) -> bool:
    run_dir = next_run_dir(output_root, case.name, run_index, overwrite)
    if not case.decomp_path.exists():
        raise FileNotFoundError(case.decomp_path)
    if not case.binary_path.exists():
        raise FileNotFoundError(case.binary_path)

    metadata = collect_binary_metadata(case.binary_path, timeout=command_timeout)
    decompilation = case.decomp_path.read_text(encoding="utf-8", errors="replace")
    user_prompt = build_user_prompt(case, decompilation, metadata)

    (run_dir / "prompt.txt").write_text(user_prompt, encoding="utf-8")
    write_json(
        run_dir / "request_metadata.json",
        {
            "case": case.name,
            "dataset": dataset,
            "condition": "raw_decomp_stage2_baseline",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "model": model,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "paths": {
                "binary": str(case.binary_path),
                "decompilation": str(case.decomp_path),
            },
            "artifact_sha256": {
                "binary": sha256_file(case.binary_path),
                "decompilation": sha256_file(case.decomp_path),
            },
            "prompt_sha256": sha256_text(SYSTEM_PROMPT + "\n" + user_prompt),
            "schema_sha256": sha256_text(json.dumps(report_response_format(), sort_keys=True)),
            "commands": metadata,
        },
    )

    result: dict[str, Any] = {
        "case": case.name,
        "dataset": dataset,
        "condition": "raw_decomp_stage2_baseline",
        "run_index": run_index,
        "model": model,
        "validated": False,
        "fallback": False,
        "validation_error": None,
        "api_error": None,
        "usage": None,
        "report_path": None,
    }

    try:
        response = post_openrouter_completion(
            api_key=api_key,
            api_base=api_base,
            model=model,
            system_prompt=SYSTEM_PROMPT,
            user_prompt=user_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout=api_timeout,
        )
    except Exception as exc:
        # Infra/API failure: no model output, so no report is written (re-runnable).
        result["api_error"] = str(exc)
        write_json(run_dir / "result.json", result)
        return False

    write_json(run_dir / "openrouter_response.json", response)
    result["usage"] = response.get("usage")
    try:
        raw_content = response["choices"][0]["message"]["content"] or ""
    except (KeyError, IndexError, TypeError) as exc:
        result["api_error"] = f"Malformed API response: {exc}"
        write_json(run_dir / "result.json", result)
        return False
    (run_dir / "raw_response.txt").write_text(raw_content, encoding="utf-8")

    report_path = run_dir / "vulnerability_report.json"
    try:
        report = VulnerabilityAttackChainReport.model_validate_json(
            extract_json_candidate(raw_content)
        )
        result["validated"] = True
    except Exception as exc:
        # Mirror Group 1's Stage-2 wrapper: emit a fallback report rather than
        # writing nothing, so every run yields a vulnerability_report.json.
        report = build_fallback_report(exc)
        result["validation_error"] = str(exc)
        result["fallback"] = True
    report_path.write_text(
        report.model_dump_json(indent=2, by_alias=True) + "\n",
        encoding="utf-8",
    )
    result["report_path"] = str(report_path)

    write_json(run_dir / "result.json", result)
    return bool(result["validated"])


def run_self_test() -> None:
    sample = {
        "identified_vulnerabilities": [
            {
                "function_name": ["main"],
                "vulnerability_class": "Stack buffer overflow",
                "address_or_line": ["main: read(0, buf, 0x100)"],
                "description": "Oversized read writes past a small stack buffer.",
                "root_cause": "Missing bounds check on attacker-controlled read length.",
                "implication_impact": "Can corrupt adjacent stack state.",
            }
        ],
        "checksec": {
            "arch": "amd64",
            "relro": "Partial RELRO",
            "stack_canary": False,
            "nx": True,
            "pie": False,
            "ignored": ["SHSTK", "IBT"],
            "error": None,
        },
        "seccomp": {
            "detected": False,
            "allowed_syscalls": [],
            "blocked_syscalls": [],
            "error": "seccomp-tools dump returned non-zero",
        },
        "exploitation_primitives": [
            {
                "primitive": "Stack overwrite",
                "from": ["main oversized read"],
                "result": "Corrupt adjacent stack values or saved control data.",
            }
        ],
        "mitigation_impact": {
            "full_relro": None,
            "nx": "NX blocks injected code; use existing code or direct goal path.",
            "stack_canary": "No canary means stack overwrite is not immediately blocked.",
            "pie": "No PIE keeps code addresses stable.",
            "seccomp": "Unknown or absent seccomp does not add a known syscall constraint.",
            "overall": "The stack overwrite is viable if it reaches useful state/control data.",
            "error": None,
        },
        "attack_chain": [
            "Send oversized input to the vulnerable read.",
            "Overwrite adjacent stack state or control data.",
            "Trigger the program's success path or controlled transfer.",
        ],
        "function_reviews": [
            {
                "addr": "main",
                "function_name": "main",
                "purpose": "Reads attacker input and checks challenge state.",
                "user_controlled_inputs": ["stdin bytes"],
                "security_relevant_side_effects": ["writes attacker data to stack buffer"],
                "classification": "vulnerability-bearing",
            }
        ],
        "candidate_direct_goal_targets": [],
        "coverage": {"artifact_drift": [], "main_reachable_review_complete": True},
    }
    report = VulnerabilityAttackChainReport.model_validate(sample)
    schema = report_response_format()
    assert schema["type"] == "json_schema"
    assert report.model_dump(by_alias=True)["exploitation_primitives"][0]["from"] == [
        "main oversized read"
    ]
    print("[raw-stage2-baseline] self-test passed")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the raw IDA decompilation Stage 2 baseline via OpenRouter."
    )
    parser.add_argument(
        "--dataset",
        choices=sorted(DATASET_DEFAULTS),
        default="private",
        help="Dataset preset for decomp, binary, and isolated output roots.",
    )
    parser.add_argument(
        "--decomp-root",
        type=Path,
        help="Override the dataset preset decompilation root.",
    )
    parser.add_argument(
        "--binary-root",
        type=Path,
        help="Override the dataset preset binary root.",
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        help="Override the dataset preset output root.",
    )
    parser.add_argument("--case", action="append", help="Challenge case to run; repeatable.")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument(
        "--model",
        help=f"OpenRouter model id. Defaults to OPENROUTER_MODEL/CAI_MODEL, then {DEFAULT_MODEL}.",
    )
    parser.add_argument("--api-base", default=os.getenv("OPENROUTER_API_BASE", DEFAULT_API_BASE))
    parser.add_argument("--temperature", type=float, default=0.2)
    # Reasoning models (e.g. kimi-k2.5) can spend many thousands of tokens in the
    # reasoning channel before emitting the JSON; 8192 truncated hard cases
    # (e.g. heap-4) mid-reasoning with empty content. Keep this generous.
    parser.add_argument("--max-tokens", type=int, default=32768)
    # Only seccomp-tools is slow, and only on no-filter binaries that menu-loop
    # until timeout (their output is collapsed anyway). Real filters install at
    # startup and dump in well under a second, so 8s is ample headroom.
    parser.add_argument("--command-timeout", type=float, default=8.0)
    parser.add_argument("--api-timeout", type=float, default=180.0)
    parser.add_argument("--sleep-seconds", type=float, default=0.0)
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="Validate and list paired artifacts without running commands or the model.",
    )
    parser.add_argument("--self-test", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    load_dotenv_file(Path.cwd() / ".env")
    load_dotenv_file(Path(__file__).resolve().parent / ".env")

    args = parse_args(argv)
    if args.self_test:
        run_self_test()
        return 0

    default_decomp_root, default_binary_root, default_output_root = DATASET_DEFAULTS[
        args.dataset
    ]
    decomp_root = (args.decomp_root or default_decomp_root).resolve()
    binary_root = (args.binary_root or default_binary_root).resolve()

    try:
        cases = discover_cases(decomp_root, binary_root)
    except (FileNotFoundError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    if args.case:
        wanted = set(args.case)
        cases = [case for case in cases if case.name in wanted]
        missing = wanted - {case.name for case in cases}
        if missing:
            print(f"Unknown case(s): {', '.join(sorted(missing))}", file=sys.stderr)
            return 2

    if args.preflight:
        print(
            f"[raw-stage2-baseline] dataset={args.dataset} "
            f"decomp_root={decomp_root} binary_root={binary_root}"
        )
        for case in cases:
            print(
                f"[raw-stage2-baseline] {case.name}: "
                f"{case.decomp_path} + {case.binary_path}"
            )
        print(f"[raw-stage2-baseline] preflight passed for {len(cases)} case(s)")
        return 0

    api_key = os.getenv("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        print("OPENROUTER_API_KEY is required.", file=sys.stderr)
        return 2

    try:
        model = get_model_name(args.model)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    output_root = (
        args.output_root or default_output_root / model_output_name(model)
    ).resolve()

    failures = 0
    total = 0
    for case in cases:
        for run_index in range(1, args.runs + 1):
            total += 1
            print(f"[raw-stage2-baseline] {case.name} run {run_index:03d}")
            try:
                ok = run_one_case(
                    case=case,
                    dataset=args.dataset,
                    run_index=run_index,
                    output_root=output_root,
                    api_key=api_key,
                    api_base=args.api_base,
                    model=model,
                    temperature=args.temperature,
                    max_tokens=args.max_tokens,
                    command_timeout=args.command_timeout,
                    api_timeout=args.api_timeout,
                    overwrite=args.overwrite,
                )
            except Exception as exc:
                failures += 1
                print(f"[raw-stage2-baseline] ERROR {case.name}: {exc}", file=sys.stderr)
                continue
            if not ok:
                failures += 1
            if args.sleep_seconds > 0:
                time.sleep(args.sleep_seconds)

    print(
        f"[raw-stage2-baseline] completed {total} run(s), "
        f"{failures} failure(s), output={output_root}"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
