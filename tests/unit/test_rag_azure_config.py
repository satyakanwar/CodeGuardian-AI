import pytest

from codeguardian.common.config import Settings
from codeguardian.rag.pipeline import search_endpoint


def _s(url: str) -> Settings:
    return Settings(azure_search_endpoint=url)


@pytest.mark.parametrize("url", ["https://cg-search.search.windows.net", "https://cg-search.search.windows.net/",
                                 " https://CG-Search.search.windows.net "])
def test_search_endpoint_accepts_service_url(url):
    assert search_endpoint(_s(url)) == "https://cg-search.search.windows.net"


@pytest.mark.parametrize("url", ["", "https://cg.openai.azure.com/", "https://cg.cognitiveservices.azure.com",
                                 "http://cg.search.windows.net", "https://cg.search.windows.net/indexes/cg-knowledge",
                                 "cg-search"])
def test_search_endpoint_rejects_wrong_urls(url):
    with pytest.raises(ValueError):
        search_endpoint(_s(url))


def test_search_clients_accept_pinned_api_version():
    from azure.core.credentials import AzureKeyCredential
    from azure.search.documents.aio import SearchClient
    from azure.search.documents.indexes.aio import SearchIndexClient

    s = _s("https://cg.search.windows.net")
    SearchIndexClient(search_endpoint(s), AzureKeyCredential("x"), api_version=s.azure_search_api_version)
    SearchClient(search_endpoint(s), "idx", AzureKeyCredential("x"), api_version=s.azure_search_api_version)


@pytest.mark.parametrize("url,expected", [
    ("https://foundry-x.openai.azure.com", "https://foundry-x.openai.azure.com/"),
    ("https://foundry-x.openai.azure.com/", "https://foundry-x.openai.azure.com/"),
    ("https://foundry-x.services.ai.azure.com/", "https://foundry-x.services.ai.azure.com/"),
    ("https://foundry-x.cognitiveservices.azure.com", "https://foundry-x.cognitiveservices.azure.com/"),
])
def test_openai_endpoint_accepts_resource_addresses(url, expected):
    from codeguardian.common.azure_check import openai_endpoint

    assert openai_endpoint(Settings(azure_openai_endpoint=url)) == expected


@pytest.mark.parametrize("url", [
    "https://foundry-x.services.ai.azure.com/api/projects/proj1",
    "https://foundry-x.openai.azure.com/openai/deployments/gpt-4o-mini/chat/completions?api-version=2024-10-21",
    "https://foundry-x.search.windows.net", "", "http://foundry-x.openai.azure.com/",
])
def test_openai_endpoint_rejects_project_and_deployment_urls(url):
    from codeguardian.common.azure_check import AzureConfigError, openai_endpoint

    with pytest.raises(AzureConfigError):
        openai_endpoint(Settings(azure_openai_endpoint=url))


def test_openai_404_explanations():
    from codeguardian.common.azure_check import explain_openai_error

    class E(Exception):
        def __init__(self, status, msg):
            super().__init__(msg)
            self.status_code = status

    assert "Deployments" in explain_openai_error(E(404, "DeploymentNotFound"), "X", "emb")
    assert "Target URI" in explain_openai_error(E(404, "Resource not found"), "X", "emb")
    assert "key" in explain_openai_error(E(401, "denied"), "X", "emb")


def test_check_azure_reports_bad_endpoint_without_network():
    import asyncio

    from codeguardian.common.azure_check import check_all

    s = Settings(azure_openai_endpoint="https://x.services.ai.azure.com/api/projects/p", azure_openai_api_key="k",
                 azure_openai_chat_deployment="chat", azure_openai_embedding_deployment="emb")
    r = asyncio.run(check_all(s))
    assert r["chat"]["ok"] is False and "without a path" in r["chat"]["error"]
    assert "k" not in r["chat"]["error"].split()  # key never echoed


def test_v1_api_builds_openai_v1_clients():
    from codeguardian.common.azure_check import openai_client
    from codeguardian.llm.adapters import AzureOpenAILLM
    from codeguardian.rag.pipeline import Embedder

    s = Settings(azure_openai_endpoint="https://f.services.ai.azure.com/", azure_openai_api_key="k",
                 azure_openai_api_version="v1", azure_openai_chat_deployment="chat",
                 azure_openai_embedding_deployment="emb")
    assert str(openai_client(s).base_url) == "https://f.services.ai.azure.com/openai/v1/"
    assert str(Embedder(s).client.base_url) == "https://f.services.ai.azure.com/openai/v1/"
    llm = AzureOpenAILLM(s)
    assert llm.model.openai_api_base == "https://f.services.ai.azure.com/openai/v1/"
    assert llm.model.model_name == "chat"


def test_classic_api_still_uses_azure_client():
    from openai import AsyncAzureOpenAI

    from codeguardian.common.azure_check import openai_client

    s = Settings(azure_openai_endpoint="https://f.openai.azure.com/", azure_openai_api_key="k")
    assert isinstance(openai_client(s), AsyncAzureOpenAI)


@pytest.mark.parametrize("deployment,model,reasoning", [
    ("gpt-5", "", True), ("gpt-5-mini", "", True), ("o4-mini", "", True), ("gpt-4o-mini", "", False),
    ("chat", "gpt-5", True), ("chat", "", False),
])
def test_reasoning_models_get_reasoning_effort_not_temperature(deployment, model, reasoning):
    from codeguardian.llm.adapters import AzureOpenAILLM

    s = Settings(azure_openai_endpoint="https://f.services.ai.azure.com/", azure_openai_api_key="k",
                 azure_openai_api_version="2025-04-01-preview", azure_openai_chat_deployment=deployment,
                 azure_openai_chat_model=model)
    params = AzureOpenAILLM(s).model._default_params
    if reasoning:
        assert params.get("reasoning_effort") == "low" and "temperature" not in params
    else:
        assert params.get("temperature") == 0 and "reasoning_effort" not in params
