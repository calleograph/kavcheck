"""Независимые фильтры столбцов каталога программ и списка производителей."""
from typing import Annotated, Literal

from pydantic import BaseModel, Field

Text = Annotated[str, Field(max_length=200)]
Count = Annotated[int, Field(ge=0, le=2_147_483_647)]
PublisherSort = Literal["publisher", "products", "top", "max_hosts"]
CatalogSort = Literal["hosts", "name", "publisher", "branches", "versions", "latest", "vulnerabilities", "first_seen"]


class CatalogFilters(BaseModel):
    product_name: Text = ""
    publisher_name: Text = ""
    branch_name: Text = ""
    latest: Text = ""
    oldest: Text = ""
    versions_min: Count | None = None
    versions_max: Count | None = None
    computers_min: Count | None = None
    computers_max: Count | None = None
    vuln_min: Count | None = None
    vuln_max: Count | None = None
    vuln_state: Literal["", "known", "none", "pending", "kev"] = ""


class PublisherFilters(BaseModel):
    vendor_name: Text = ""
    top_product: Text = ""
    products_min: Count | None = None
    products_max: Count | None = None
    largest_min: Count | None = None
    largest_max: Count | None = None
