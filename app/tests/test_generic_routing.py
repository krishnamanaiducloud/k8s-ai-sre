"""
test_generic_routing.py - Regression tests for generic chat vs RCA routing.

Run with:
    python -m pytest tests/test_generic_routing.py -v
    python tests/test_generic_routing.py
"""

from __future__ import annotations

import os
import sys
import types

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)


def test_kubernetes_probe_questions_and_live_monitoring():
    from intent_router import detect_intent, route_intent

    for question in (
        "Explain how a Kubernetes readiness probe changes service traffic to a pod.",
        "What is a liveness probe?",
        "What does a startupProbe do?",
    ):
        assert route_intent(detect_intent(question)) == "generic"
    assert route_intent(detect_intent("Show my failing synthetic probes")) == "synthetic"


def _install_requests_stub_if_needed() -> None:
    try:
        import requests  # noqa: F401

        return
    except ModuleNotFoundError:
        pass

    requests_stub = types.ModuleType("requests")
    adapters_stub = types.ModuleType("requests.adapters")

    class RequestException(Exception):
        pass

    class ConnectionError(RequestException):
        pass

    class Timeout(RequestException):
        pass

    class DummyResponse:
        status_code = 503
        text = ""

        def raise_for_status(self) -> None:
            raise RequestException("requests is not installed in this test environment")

        def json(self) -> dict:
            return {}

    class DummySession:
        def __init__(self) -> None:
            self.headers = {}

        def mount(self, *args, **kwargs) -> None:
            return None

        def get(self, *args, **kwargs) -> DummyResponse:
            return DummyResponse()

        def post(self, *args, **kwargs) -> DummyResponse:
            return DummyResponse()

    class HTTPAdapter:
        def __init__(self, *args, **kwargs) -> None:
            return None

    def _request(*args, **kwargs) -> DummyResponse:
        return DummyResponse()

    requests_stub.Session = DummySession
    requests_stub.get = _request
    requests_stub.post = _request
    requests_stub.exceptions = types.SimpleNamespace(
        RequestException=RequestException,
        ConnectionError=ConnectionError,
        Timeout=Timeout,
    )
    adapters_stub.HTTPAdapter = HTTPAdapter

    sys.modules["requests"] = requests_stub
    sys.modules["requests.adapters"] = adapters_stub


_install_requests_stub_if_needed()

from intent_router import detect_intent, extract_namespace, extract_pod, route_intent
import agent
from sre_prompt import is_valid_data


_RICH_BRILLIO_LLM_ANSWER = (
    "Brillio LLC is a digital technology consulting and services company. "
    "It works with large enterprises that want to modernize applications, "
    "data platforms, cloud systems, and customer-facing digital products. "
    "Its service areas commonly include AI and analytics, data engineering, "
    "product and platform engineering, cloud modernization, automation, and "
    "experience design. Brillio is typically hired when a company needs help "
    "turning business goals into production-ready digital systems. In plain "
    "English, it helps organizations build and improve the technology they use "
    "to serve customers, run operations, and make decisions. A client might "
    "bring in Brillio to accelerate a cloud migration, build a new digital "
    "channel, improve data quality, or add AI-driven automation to a business "
    "process. The value is usually a mix of engineering delivery, consulting "
    "guidance, and practical implementation support."
)

_TERSE_BRILLIO_LLM_ANSWER = (
    "Brillio LLC is a digital technology company that helps businesses with "
    "AI, analytics, cloud modernization, and product engineering."
)

_EXPANDED_BRILLIO_LLM_ANSWER = (
    "Brillio LLC is a digital technology consulting and services company that "
    "helps enterprises design, build, and modernize software-driven business "
    "capabilities. It works with organizations that want to improve customer "
    "experiences, make better use of data, automate operations, and move older "
    "systems onto more flexible cloud platforms. Its work commonly spans AI "
    "and analytics, data engineering, cloud transformation, product and "
    "platform engineering, digital experience, quality engineering, and "
    "managed technology services.\n\n"
    "A customer would typically hire Brillio when it needs more than advice "
    "and wants a partner that can help turn a business goal into production "
    "software. In plain English, Brillio helps companies build modern digital "
    "products, connect data to decisions, and improve the technology that "
    "supports customers, employees, and day-to-day operations."
)

_RICH_GENERIC_LLM_ANSWER = (
    "Entropy is a concept used in thermodynamics, statistical mechanics, and "
    "information theory to describe how dispersed, unavailable, or uncertain "
    "energy or information is within a system. In thermodynamics, it helps "
    "explain why heat naturally flows from hotter objects to colder ones and "
    "why some energy becomes less useful for doing work. In statistical terms, "
    "entropy is related to the number of microscopic arrangements that can "
    "produce the same visible state.\n\n"
    "The idea matters because it explains the direction of many natural "
    "processes, from cooling coffee to engines losing efficiency. In plain "
    "English, entropy is a way to talk about energy spreading out and systems "
    "becoming harder to perfectly reverse."
)

_TERSE_GENERIC_LLM_ANSWER = (
    "Entropy is a measure of energy dispersal, uncertainty, or unavailable work in a system."
)

_EXPANDED_GENERIC_LLM_ANSWER = (
    "Entropy is a measure of how dispersed, unavailable, or uncertain energy or "
    "information is in a system. In thermodynamics, it helps explain why heat "
    "flows from hot objects to cold objects, why engines cannot turn all heat "
    "into useful work, and why many physical processes have a natural direction. "
    "In statistical mechanics, entropy relates to how many microscopic "
    "arrangements can produce the same overall state.\n\n"
    "The concept matters because it connects everyday observations with deep "
    "physical laws. Cooling coffee, friction, battery discharge, and mixing "
    "fluids all involve energy becoming more spread out. In plain English, "
    "entropy is a way to describe energy spreading out and systems becoming "
    "harder to perfectly reverse."
)


def test_company_lookup_routes_to_generic():
    intent = detect_intent("what is brillio?")
    assert route_intent(intent) == "generic"


def test_arbitrary_concept_questions_route_to_generic():
    for question in (
        "What is photosynthesis?",
        "Explain machine learning",
        "How to make tea?",
        "Who is Ada Lovelace?",
    ):
        intent = detect_intent(question)
        assert route_intent(intent) == "generic", question


def test_operational_cluster_question_routes_to_rca_path():
    intent = detect_intent("what is wrong with my cluster?")
    assert route_intent(intent) in {"cluster", "cluster_deep", "correlation"}


def test_pod_restart_questions_route_to_cluster_diagnostics():
    for question in (
        "why pods are retarted multiple times?",
        "why pods are restarted multiple times?",
        "why are pods restarting multiple times?",
        "show restarted pods",
    ):
        intent = detect_intent(question)
        assert route_intent(intent) == "cluster_deep", question
        assert intent["confidence"] >= 0.9
        assert "pod_restart_detected" in intent["signals"]


def test_qualified_pod_reference_routes_to_pod_with_namespace():
    examples = (
        ("Check about kube-system/kindnet-cb4tk ? Why it restarted multiple times?", "kindnet-cb4tk"),
        (
            "Check about kube-system/kube-controller-manager-aiops-demo-control-plane ? "
            "Why it restarted multiple times?",
            "kube-controller-manager-aiops-demo-control-plane",
        ),
        (
            "Check about monitoring/prometheus-kube-prometheus-stack-prometheus-0",
            "prometheus-kube-prometheus-stack-prometheus-0",
        ),
        ("Check about istio-system/istiod-54856f99c-8vqvz", "istiod-54856f99c-8vqvz"),
        ("Check about logging/loki-canary-cn4x7", "loki-canary-cn4x7"),
        ("Check about tracing/tempo-0", "tempo-0"),
    )

    for question, pod_name in examples:
        intent = detect_intent(question)

        assert route_intent(intent) == "pod"
        assert intent["pod_name"] == pod_name
        assert intent["namespace"] in question
        assert extract_pod(question) == pod_name
        assert extract_namespace(question) in question


def test_pod_summary_parser_handles_namespaced_single_pod_output():
    facts = agent.extract_pod_facts(
        {
            "pod_summary": (
                "===== POD SUMMARY: kube-system/kindnet-cb4tk =====\n"
                "NAME            READY   STATUS    RESTARTS         AGE\n"
                "kindnet-cb4tk   1/1     Running   22 (4h30m ago)   2d20h\n"
            ),
            "describe": "",
            "logs": "",
            "previous_logs": "",
            "events": "",
        }
    )

    assert facts["namespace"] == "kube-system"
    assert facts["pod_name"] == "kindnet-cb4tk"
    assert facts["status"] == "Running"
    assert facts["restarts"] == 22
    assert facts["failing_resources"] == [
        {
            "namespace": "kube-system",
            "pod": "kindnet-cb4tk",
            "status": "Running",
            "restarts": 22,
        }
    ]


def test_running_pod_restart_history_is_not_reported_as_active_crashloop():
    desc = """
Containers:
  kindnet-cni:
    State:          Running
    Last State:     Terminated
      Reason:       Unknown
      Exit Code:    255
      Finished:     Thu, 21 May 2026 07:48:20 -0500
    Restart Count:  22
"""
    facts = {
        "namespace": "kube-system",
        "pod_name": "kindnet-cb4tk",
        "status": "Running",
        "restarts": 22,
        "failing_resources": [
            {
                "namespace": "kube-system",
                "pod": "kindnet-cb4tk",
                "status": "Running",
                "restarts": 22,
            }
        ],
        "__desc__kube-system__kindnet-cb4tk": desc,
        "__logs__kube-system__kindnet-cb4tk": "I0521 handling current node",
        "__prev__kube-system__kindnet-cb4tk": "I0521 handling current node",
        "primary_root_cause": {
            "severity": "INFO",
            "type": "Unknown",
            "root_cause": "No issues detected",
            "confidence": 1.0,
        },
    }

    diag = agent._diagnose_pod(
        "kube-system", "kindnet-cb4tk", "Running", 22, desc, "I0521 handling current node", "", ""
    )
    finding = diag["findings"][0]
    assert finding["category"] == "RestartHistory"
    assert finding["severity"] == "MEDIUM"
    assert "exit code `255`" in finding["root_cause"]

    out = agent._build_diagnostic_fallback(facts, "pod")
    assert "Pod Restart / Failure Analysis" in out
    assert "Nodes: **?**" not in out
    assert "Primary Root Cause" not in out
    assert "HIGH" not in out
    assert "CrashLoopBackOff**" not in out


def test_static_pod_yaml_command_field_is_not_kubectl_failure():
    diagnostics = {
        "pod_summary": "NAME READY STATUS RESTARTS AGE\nkube-controller-manager-node 1/1 Running 52 2d",
        "describe": "Name: kube-controller-manager-node\nNamespace: kube-system",
        "pod_yaml": ("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - command:\n    - kube-controller-manager\n"),
    }

    assert is_valid_data(diagnostics)


def test_actual_kubectl_command_error_block_is_invalid():
    diagnostics = {
        "pod_summary": "===== POD SUMMARY: kube-system/example =====\nCOMMAND: kubectl get pod example\nERROR: timed out",
        "describe": "Name: example",
        "pod_yaml": "apiVersion: v1\nkind: Pod",
    }

    assert not is_valid_data(diagnostics)


def test_generic_answer_uses_profile_fast_path_for_known_company_question():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_strict = os.environ.get("GENERIC_STRICT_FACTS")
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append((prompt, kwargs))
        return _RICH_BRILLIO_LLM_ANSWER

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        os.environ["GENERIC_STRICT_FACTS"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("what is brillio?")

        assert out.startswith("Brillio LLC is")
        assert len(out.split()) >= 80
        assert not calls, "known local profiles should not call the LLM"
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env
        if saved_strict is None:
            os.environ.pop("GENERIC_STRICT_FACTS", None)
        else:
            os.environ["GENERIC_STRICT_FACTS"] = saved_strict


def test_generic_answer_has_deterministic_common_reference_answers():
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append((prompt, kwargs))
        return "ERROR: should not call LLM for deterministic references"

    try:
        agent.call_llm = fake_call_llm

        bluecross = agent.answer_generic("What is bluecross?")
        centene = agent.answer_generic("What is Centene?")
        insurance = agent.answer_generic("What is insurance?")
        swarm = agent.answer_generic("What is Docker Swarm?")
        dockerfile = agent.answer_generic("What is a Dockerfile?")
        photosynthesis = agent.answer_generic("What is photosynthesis?")

        assert bluecross.startswith("Blue Cross usually refers")
        assert "health insurance" in bluecross
        assert centene.startswith("Centene Corporation is")
        assert "Medicaid" in centene
        assert insurance.startswith("Insurance is")
        assert "premium" in insurance
        assert swarm.startswith("Docker Swarm is")
        assert "cluster of Docker Engine nodes" in swarm
        assert dockerfile.startswith("A Dockerfile is")
        assert photosynthesis.startswith("Photosynthesis is")
        assert not calls
    finally:
        agent.call_llm = saved_call_llm


def test_generic_answer_uses_llm_for_any_generic_question():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append((prompt, kwargs))
        return _RICH_GENERIC_LLM_ANSWER

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("What is entropy?")

        assert out == _RICH_GENERIC_LLM_ANSWER
        assert calls, "every generic answer should call the LLM"
        assert "Question: What is entropy?" in calls[0][0]
        assert "Entropy is" not in calls[0][0].split("Question:", 1)[0]
        assert calls[0][1]["task_type"] == "generic"
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_generic_answer_keeps_valid_concise_llm_response():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_repair = os.environ.get("GENERIC_LLM_REPAIR_ENABLED")
    saved_call_llm = agent.call_llm
    concise = (
        "Entropy is a measure of energy dispersal or uncertainty in a system. "
        "It helps explain why heat spreads and why physical processes have a preferred direction."
    )

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        os.environ["GENERIC_LLM_REPAIR_ENABLED"] = "false"
        agent.call_llm = lambda _prompt, **_kwargs: concise

        assert agent.answer_generic("What is entropy?") == concise
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env
        if saved_repair is None:
            os.environ.pop("GENERIC_LLM_REPAIR_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_REPAIR_ENABLED"] = saved_repair


def test_analyze_routes_generic_question_to_llm():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append((prompt, kwargs))
        return _RICH_GENERIC_LLM_ANSWER

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.analyze("Explain machine learning")

        assert out == _RICH_GENERIC_LLM_ANSWER
        assert calls, "generic analyze() path should call the LLM"
        assert "Question: Explain machine learning" in calls[0][0]
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_known_company_answer_comes_from_profile_by_default():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append((prompt, kwargs))
        return _RICH_BRILLIO_LLM_ANSWER

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("What is Brillio LLC?")

        assert out.startswith("Brillio LLC is")
        assert not calls
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_generic_answer_uses_profile_fallback_on_llm_timeout():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_call_llm = agent.call_llm

    def fake_call_llm(prompt: str, **kwargs) -> str:
        return "ERROR: LLM call failed -> Timeout"

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("What is Brillio LLC?")

        assert out.startswith("Brillio LLC is")
        assert "local LLM did not return" not in out
        assert "Details:" not in out
        assert len(out.split()) >= 80
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_generic_answer_has_fast_company_fallbacks_for_short_questions():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_call_llm = agent.call_llm

    def fake_call_llm(prompt: str, **kwargs) -> str:
        return "ERROR: LLM call failed -> Timeout"

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        dassault = agent.answer_generic("Dassault Systems?")
        sinitron = agent.answer_generic("What about Sinitron Technologies?")

        assert "Dassault" in dassault
        assert "3DEXPERIENCE" in dassault
        assert "Sinitron Technologies" in sinitron
        assert "limited reliable public detail" in sinitron
        assert "Details:" not in dassault + sinitron
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_generic_answer_uses_profile_when_llm_leaks_reasoning_for_known_company():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append(prompt)
        if len(calls) == 1:
            return 'I should check if this is Kubernetes, but the question is clearly about the company name "Br'
        assert "Draft to clean:" in prompt
        return _RICH_BRILLIO_LLM_ANSWER

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("wat brillio do?")

        assert out.startswith("Brillio LLC is")
        assert len(calls) == 0
        assert "I should" not in out
        assert "company name" not in out
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_generic_answer_strips_first_person_memory_preamble():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_call_llm = agent.call_llm

    def fake_call_llm(prompt: str, **kwargs) -> str:
        return (
            "I remember that Brillio is a digital technology consulting company "
            "that helps enterprises modernize products, data platforms, AI "
            "systems, cloud infrastructure, and customer experiences."
        )

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("What is Brillio LLC?")

        assert out.startswith("Brillio LLC is")
        assert "I remember" not in out
        assert len(out.split()) >= 80
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_generic_answer_uses_profile_when_known_company_answer_is_fragmented():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append(prompt)
        if len(calls) == 1:
            return (
                "Brillio is a well-known company in the tech industry that provides "
                "IT services, consulting, and digital transformation solutions.\n\n"
                'The most accurate and concise answer would be: "Brillio is a'
            )
        assert "Draft to clean:" in prompt
        return _RICH_BRILLIO_LLM_ANSWER

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("wat brillio do?")

        assert out.startswith("Brillio LLC is")
        assert len(calls) == 0
        assert "The most accurate" not in out
        assert '"Brillio is a' not in out
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_generic_answer_uses_profile_when_llm_repair_would_timeout():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append(prompt)
        if len(calls) == 1:
            return "I should check if this is Kubernetes, but the question is clearly about the company name."
        return "ERROR: LLM call failed -> Timeout"

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("wat brillio do?")

        assert out.startswith("Brillio LLC is")
        assert "I called the local LLM" not in out
        assert "Details:" not in out
        assert len(calls) == 0
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_generic_answer_expands_short_company_answer_with_profile():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append(prompt)
        if len(calls) == 1:
            return _TERSE_BRILLIO_LLM_ANSWER
        if len(calls) == 2:
            assert "Draft to clean:" in prompt
            return _TERSE_BRILLIO_LLM_ANSWER
        assert "Expanded final answer:" in prompt
        return _EXPANDED_BRILLIO_LLM_ANSWER

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("What is Brillio LLC?")

        assert out.startswith("Brillio LLC is")
        assert len(out.split()) >= 100
        assert len(calls) == 0
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_generic_answer_expands_short_non_company_answer_with_llm():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_repair = os.environ.get("GENERIC_LLM_REPAIR_ENABLED")
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append(prompt)
        if len(calls) == 1:
            return _TERSE_GENERIC_LLM_ANSWER
        if len(calls) == 2:
            assert "Draft to clean:" in prompt
            assert "Define the topic clearly" in prompt
            return _TERSE_GENERIC_LLM_ANSWER
        assert "Expanded final answer:" in prompt
        assert "Define the topic clearly" in prompt
        return _EXPANDED_GENERIC_LLM_ANSWER

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        os.environ["GENERIC_LLM_REPAIR_ENABLED"] = "true"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("What is entropy?")

        assert out == _EXPANDED_GENERIC_LLM_ANSWER
        assert len(out.split()) >= 100
        assert len(calls) == 3
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env
        if saved_repair is None:
            os.environ.pop("GENERIC_LLM_REPAIR_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_REPAIR_ENABLED"] = saved_repair


def test_generic_answer_uses_local_profile_when_llm_disabled():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    try:
        os.environ["GENERIC_LLM_ENABLED"] = "false"

        out = agent.answer_generic("what is brillio?")

        assert out.startswith("Brillio LLC is")
    finally:
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_unknown_generic_answer_reports_when_llm_disabled():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    try:
        os.environ["GENERIC_LLM_ENABLED"] = "false"

        out = agent.answer_generic("What is a completely unknown business concept?")

        assert "generic LLM answering is disabled" in out
        assert "GENERIC_LLM_ENABLED=true" in out
    finally:
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env


def test_long_generic_question_uses_static_fallback_without_llm():
    saved_env = os.environ.get("GENERIC_LLM_ENABLED")
    saved_limit = os.environ.get("GENERIC_LLM_MAX_INPUT_CHARS")
    saved_call_llm = agent.call_llm
    calls = []

    def fake_call_llm(prompt: str, **kwargs) -> str:
        calls.append(prompt)
        return _RICH_GENERIC_LLM_ANSWER

    try:
        os.environ["GENERIC_LLM_ENABLED"] = "true"
        os.environ["GENERIC_LLM_MAX_INPUT_CHARS"] = "400"
        agent.call_llm = fake_call_llm

        out = agent.answer_generic("What is " + ("very long context " * 80))

        assert "Question Too Large" in out
        assert not calls
    finally:
        agent.call_llm = saved_call_llm
        if saved_env is None:
            os.environ.pop("GENERIC_LLM_ENABLED", None)
        else:
            os.environ["GENERIC_LLM_ENABLED"] = saved_env
        if saved_limit is None:
            os.environ.pop("GENERIC_LLM_MAX_INPUT_CHARS", None)
        else:
            os.environ["GENERIC_LLM_MAX_INPUT_CHARS"] = saved_limit


if __name__ == "__main__":
    tests = [
        test_company_lookup_routes_to_generic,
        test_arbitrary_concept_questions_route_to_generic,
        test_operational_cluster_question_routes_to_rca_path,
        test_pod_restart_questions_route_to_cluster_diagnostics,
        test_qualified_pod_reference_routes_to_pod_with_namespace,
        test_pod_summary_parser_handles_namespaced_single_pod_output,
        test_running_pod_restart_history_is_not_reported_as_active_crashloop,
        test_static_pod_yaml_command_field_is_not_kubectl_failure,
        test_actual_kubectl_command_error_block_is_invalid,
        test_generic_answer_uses_profile_fast_path_for_known_company_question,
        test_generic_answer_has_deterministic_common_reference_answers,
        test_generic_answer_uses_llm_for_any_generic_question,
        test_generic_answer_keeps_valid_concise_llm_response,
        test_analyze_routes_generic_question_to_llm,
        test_known_company_answer_comes_from_profile_by_default,
        test_generic_answer_uses_profile_fallback_on_llm_timeout,
        test_generic_answer_has_fast_company_fallbacks_for_short_questions,
        test_generic_answer_uses_profile_when_llm_leaks_reasoning_for_known_company,
        test_generic_answer_strips_first_person_memory_preamble,
        test_generic_answer_uses_profile_when_known_company_answer_is_fragmented,
        test_generic_answer_uses_profile_when_llm_repair_would_timeout,
        test_generic_answer_expands_short_company_answer_with_profile,
        test_generic_answer_expands_short_non_company_answer_with_llm,
        test_generic_answer_uses_local_profile_when_llm_disabled,
        test_unknown_generic_answer_reports_when_llm_disabled,
        test_long_generic_question_uses_static_fallback_without_llm,
    ]
    failures = 0
    for test in tests:
        try:
            test()
            print(f"PASS {test.__name__}")
        except Exception as exc:
            failures += 1
            print(f"FAIL {test.__name__}: {type(exc).__name__}: {exc}")
    sys.exit(1 if failures else 0)
