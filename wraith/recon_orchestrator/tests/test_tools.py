import json
import pytest
from app.tools.subfinder import SubfinderTool
from app.tools.httpx_probe import HttpxProbeTool
from app.tools.katana import KatanaTool
from app.forms import extract_forms
from app.tools.naabu import NaabuTool
import os

def test_subfinder_parser():
    tool = SubfinderTool()
    base_path = os.path.dirname(__file__)
    with open(os.path.join(base_path, "fixtures/subfinder.jsonl"), "r") as f:
        output = f.read()
    results = tool.parse_output(output)
    assert len(results.hosts) == 2
    assert results.hosts[0].value == "sub1.example.com"

def test_httpx_parser():
    tool = HttpxProbeTool()
    base_path = os.path.dirname(__file__)
    with open(os.path.join(base_path, "fixtures/httpx.jsonl"), "r") as f:
        output = f.read()
    results = tool.parse_output(output)
    assert len(results.endpoints) == 2
    assert results.endpoints[1].url == "https://api.example.com"

def test_katana_parser():
    tool = KatanaTool()
    base_path = os.path.dirname(__file__)
    with open(os.path.join(base_path, "fixtures/katana.jsonl"), "r") as f:
        output = f.read()
    results = tool.parse_output(output)
    assert len(results.endpoints) == 2
    assert results.endpoints[0].url == "https://example.com/about"
    assert results.endpoints[1].method == "POST"

def test_katana_parser_keeps_query_parameters():
    tool = KatanaTool()
    output = json.dumps({
        "request": {
            "endpoint": "http://example.com/search?q=apple&page=2",
            "method": "GET",
        }
    })
    results = tool.parse_output(output)

    assert [(p.name, p.location, p.example_value)
            for p in results.endpoints[0].parameters] == [
        ("q", "query", "apple"), ("page", "query", "2")]


def test_html_form_extraction_finds_get_parameters():
    html = '''
    <form action="/vulnerabilities/sqli/" method="GET">
      <input type="text" name="id" value="1">
      <input type="submit" name="Submit" value="Submit">
    </form>
    '''
    forms = extract_forms(html, "http://dvwa.local/vulnerabilities/sqli/")

    assert len(forms) == 1
    assert forms[0].url == "http://dvwa.local/vulnerabilities/sqli/"
    assert forms[0].method == "GET"
    assert [(p.name, p.location, p.example_value) for p in forms[0].parameters] == [
        ("id", "query", "1"), ("Submit", "query", "Submit")]


def test_naabu_parser():
    tool = NaabuTool()
    base_path = os.path.dirname(__file__)
    with open(os.path.join(base_path, "fixtures/naabu.jsonl"), "r") as f:
        output = f.read()
    results = tool.parse_output(output)
    assert len(results.ports) == 2
    assert results.ports[0].number == 80
    assert results.ports[1].number == 443


def test_naabu_parser_deduplicates_ports():
    tool = NaabuTool()
    output = '\n'.join([
        '{"host":"example.com","port":443}',
        '{"host":"EXAMPLE.COM","port":443}',
    ])

    results = tool.parse_output(output)

    assert len(results.ports) == 1
    assert results.ports[0].number == 443
