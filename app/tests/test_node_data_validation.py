import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

from agent import _is_error_string, is_valid_node_data


def test_command_error_block_is_not_data():
    value = "COMMAND: kubectl get nodes -o wide\nEXIT_CODE: 1\nSTDERR:\nForbidden"
    assert _is_error_string(value)


def test_empty_optional_node_output_cannot_mask_failed_node_query():
    node_data = {
        "nodes": "COMMAND: kubectl get nodes -o wide\nEXIT_CODE: 1\nSTDERR:\nForbidden",
        "node_describe": "COMMAND: kubectl describe nodes\nEXIT_CODE: 1\nSTDERR:\nForbidden",
        "node_usage": "(no output)",
    }
    assert not is_valid_node_data(node_data)


def test_valid_node_table_is_accepted_without_metrics():
    node_data = {
        "nodes": "NAME STATUS ROLES AGE VERSION\nworker-1 Ready worker 2d v1.31.0",
        "node_describe": "(no output)",
        "node_usage": "(no output)",
    }
    assert is_valid_node_data(node_data)
