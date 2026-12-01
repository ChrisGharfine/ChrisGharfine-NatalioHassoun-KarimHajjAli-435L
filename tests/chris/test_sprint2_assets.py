import pytest
from sqlalchemy import inspect

from services.assets.schemas import AssetFilters
from pydantic import ValidationError


def test_status_search_index_matches_ordered_query(db_engine):
    indexes = inspect(db_engine).get_indexes("assets")
    assert any(index["column_names"] == ["status", "id"] for index in indexes)


def test_inactive_assets_are_returned_in_id_order(api_clients, auth_headers, asset_body):
    client = api_clients["assets"]
    headers = auth_headers()
    expected = []
    for status in ("inactive", "active", "inactive"):
        response = client.post("/assets", headers=headers, json=asset_body | {"status": status})
        assert response.status_code == 201
        if status == "inactive":
            expected.append(response.json()["id"])
    found = client.get("/assets/search?status=inactive", headers=headers)
    assert [row["id"] for row in found.json()] == expected


def test_unknown_inventory_status():
    with pytest.raises(ValidationError):
        AssetFilters(status="retired")
