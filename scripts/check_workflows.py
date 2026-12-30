#!/usr/bin/env python3
"""Check how GitHub runs the Validator tests and 6529 Writer.

Read workflow files as data with PyYAML 6.0.3. Read the scripts themselves
in review, including changes to this check.
"""

import argparse
import sys
from pathlib import Path

import yaml

ACTIONS = {
    "checkout": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "writer": "6529-Collections/6529-writer@c4367d585cea663be630b97356a8654455a3b3ab",
}
JOBS = {
    "ci.yml": {"repository", "test", "delivery", "build", "vectors", "dependencies", "checks"},
    "writing.yml": {"writing"},
}
SYSTEMS = ["ubuntu-latest", "macos-latest", "windows-latest"]
DELIVERY = "cargo test --workspace --locked --test chain_home_delivery"
DELIVERY_ENV = {
    "CARGO_PROFILE_TEST_OPT_LEVEL": "2",
    "CARGO_PROFILE_TEST_DEBUG_ASSERTIONS": "true",
    "CARGO_PROFILE_TEST_OVERFLOW_CHECKS": "true",
    "CARGO_BUILD_JOBS": "2",
    "CARGO_TARGET_DIR": "t.noindex",
}
PUBLIC = "github.event.repository.visibility == 'public'"


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Workflow(yaml.BaseLoader):
    """Keep 'on' as text and refuse duplicate keys."""

    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep=deep)
        require(len(result) == len(node.value), "duplicate key")
        return result


def check_job(name, job):
    keys = {"name", "runs-on", "timeout-minutes", "steps", "if", "needs"}
    if name in {"test", "delivery"}:
        keys.update({"strategy", "env"})
        require(job["strategy"] == {"fail-fast": "false", "matrix": {"os": SYSTEMS}}, "test systems")
        require(job["runs-on"] == "${{ matrix.os }}", "test runner")
        expected = {"RUST_TEST_THREADS": "4"} if name == "test" else DELIVERY_ENV
        require(job["env"] == expected, f"{name} environment")
    else:
        require(job["runs-on"] == "ubuntu-24.04", f"{name} runner")
    require(job.keys() <= keys, f"{name} job options")
    require(0 < int(job["timeout-minutes"]) <= 300, f"{name} timeout")
    if name in {"repository", "writing"}:
        require(job["if"] == PUBLIC and "needs" not in job, f"{name} visibility")
    elif name == "checks":
        require(job["name"] == "Validator checks", "required check name")
        require(job["if"] == f"always() && {PUBLIC}", "required check condition")
        require(set(job["needs"]) == JOBS["ci.yml"] - {"checks"}, "required jobs")
    else:
        require(job["needs"] == "repository" and "if" not in job, f"{name} prerequisite")

    steps = job["steps"]
    if name == "checks":
        require(len(steps) == 1 and steps[0]["env"] == {"RESULTS": "${{ toJSON(needs) }}"}, "job results")
    else:
        args = {"persist-credentials": "false"}
        if name == "repository":
            args["fetch-depth"] = "0"
        require(steps[0] == {"uses": ACTIONS["checkout"], "with": args}, f"{name} checkout")
        steps = steps[1:]
    if name == "writing":
        require(job["name"] == "writing", "required writing check name")
        require(steps[-1] == {"uses": ACTIONS["writer"], "with": {"mode": "all"}}, "writer version or scope")
        steps = steps[:-1]

    require(steps, f"{name} has no checks")
    if name == "test":
        workspace = [step for step in steps if step.get("id") == "workspace-tests"]
        require(len(workspace) == 1, "one workspace step")
        require(workspace[0]["run"] == "cargo test --workspace --locked --no-fail-fast", "workspace tests")
        require(workspace[0].get("env") == {"P2P_DELIVERY_SIMS": "skip"}, "workspace environment")
    elif name == "delivery":
        runs = [step.get("run") for step in steps if "chain_home_delivery" in step.get("run", "")]
        require(runs == [DELIVERY + " --no-run", DELIVERY + " -- --test-threads=1 --nocapture"], "delivery tests")
        require(steps[-1].get("run") == runs[-1], "run delivery tests last")
        require(steps[-1].get("env") == {"P2P_DELIVERY_SIMS": "run"}, "delivery environment")
        require(steps[-1].get("timeout-minutes") == "90", "delivery timeout")

    for step in steps:
        allowed = {"name", "run", "shell"}
        if name == "test" and step.get("id") == "workspace-tests":
            allowed.update({"id", "env"})
        elif name == "delivery" and step is steps[-1]:
            allowed.update({"env", "timeout-minutes"})
        elif name in {"test", "delivery"} and step.get("shell") == "pwsh":
            allowed.add("if")
            require(step["if"] == "runner.os == 'Windows'", "Windows condition")
        if name == "checks":
            allowed.add("env")
        require(step.keys() <= allowed, f"{name} step options")
        require("${{" not in step["run"], f"{name} expression in a shell script")


def check_file(filename, text):
    forbidden = (yaml.tokens.AliasToken, yaml.tokens.AnchorToken, yaml.tokens.TagToken, yaml.tokens.DirectiveToken)
    require(not any(isinstance(token, forbidden) for token in yaml.scan(text, Loader=Workflow)), "unexpected YAML syntax")
    data = yaml.load(text, Loader=Workflow)
    require(data.keys() <= {"name", "on", "permissions", "concurrency", "env", "jobs"}, "workflow options")
    require(data["on"] == {event: {"branches": ["main"]} for event in ("push", "pull_request")}, "triggers")
    require(data["permissions"] == {"contents": "read"}, "token permissions")
    expected_env = {"CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_TEST_DEBUG": "0"}
    require(data.get("env", {}) == (expected_env if filename == "ci.yml" else {}), "workflow environment")
    require(data["jobs"].keys() == JOBS[filename], "job list")
    for name, job in data["jobs"].items():
        check_job(name, job)


def self_test(sources):
    mutations = [
        ("pull_request:", "pull_request_target:"),
        ("contents: read", "contents: write"),
        ("contents: read", "contents: read\n  contents: write"),
        ("ubuntu-24.04", "self-hosted"),
        ("ubuntu-latest", "self-hosted"),
        ("visibility == 'public'", "visibility == 'private'"),
        ("persist-credentials: false", "persist-credentials: true"),
        (ACTIONS["checkout"], "actions/checkout@main"),
        ("run: rustup show active-toolchain", "run: echo ${{ github.head_ref }}"),
        ("needs: repository", "needs: test"),
        (", dependencies]", "]"),
        (", delivery, build", ", build"),
        ('CARGO_PROFILE_TEST_DEBUG_ASSERTIONS: "true"', 'CARGO_PROFILE_TEST_DEBUG_ASSERTIONS: "false"'),
        ('CARGO_PROFILE_TEST_OVERFLOW_CHECKS: "true"', 'CARGO_PROFILE_TEST_OVERFLOW_CHECKS: "false"'),
        ("P2P_DELIVERY_SIMS: run", "P2P_DELIVERY_SIMS: skip"),
        ("--test-threads=1 --nocapture", "--test-threads=2 --nocapture"),
        ("--test-threads=1 --nocapture", "--test-threads=1 --nocapture --skip under_strangers"),
        ("--no-fail-fast", "--no-run"),
        ("        timeout-minutes: 90", "        if: false\n        timeout-minutes: 90"),
        ("        timeout-minutes: 90", "        continue-on-error: true\n        timeout-minutes: 90"),
        ("mode: all", "mode: changed"),
        (ACTIONS["writer"], "6529-Collections/6529-writer@main"),
    ]
    for old, new in mutations:
        filename = "ci.yml" if old in sources["ci.yml"] else "writing.yml"
        text = sources[filename]
        require(old in text, f"missing self-test example for {old}")
        try:
            check_file(filename, text.replace(old, new, 1))
        except ValueError:
            continue
        raise ValueError(f"accepted a change from {old} to {new}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    directory = Path(__file__).resolve().parents[1] / ".github" / "workflows"
    require({p.name for p in directory.iterdir()} == JOBS.keys(), "unexpected or missing workflow file")
    sources = {}
    for filename in JOBS:
        path = directory / filename
        require(path.is_file() and not path.is_symlink(), f"{filename} must be a regular file")
        sources[filename] = path.read_text(encoding="utf-8")
        check_file(filename, sources[filename])
    if args.self_test:
        self_test(sources)
    print("Checked both workflows.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, AttributeError, IndexError, ValueError, yaml.YAMLError) as error:
        sys.exit(f"Workflow check failed. {error}")
