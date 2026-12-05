"""Pydantic request models for the print proxy API."""

from __future__ import annotations

import re

from pydantic import BaseModel, Field, field_validator

# Print queue names: letters/digits plus . _ - (CUPS/IPP style), 1-128 chars.
_QUEUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class QueryRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253, description="要查询 A 记录的域名")
    timeout: float = Field(
        default=2.0,
        ge=0.05,
        le=30.0,
        description="本次调用的最长等候时间（秒）；并发调用各自计时",
    )
    refresh: bool = Field(
        default=False,
        description="为 true 时跳过新鲜缓存直接向权威端查询（仍受 timeout 约束）",
    )


class DomainUpsertRequest(BaseModel):
    addresses: list[str] = Field(..., min_length=1, description="A 记录地址列表")
    ttl: int = Field(default=60, ge=0, le=86400)
    delay: float | None = Field(
        default=None, ge=0.0, le=300.0, description="权威端对该域名的应答延迟（秒）"
    )


class DelayRequest(BaseModel):
    domain: str | None = Field(default=None, description="留空则设置全局默认延迟")
    seconds: float = Field(..., ge=0.0, le=300.0)


class ListingCheckRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253, description="要核查上架的打印域名")
    queue: str = Field(..., min_length=1, max_length=128, description="要核查的队列名")
    timeout: float = Field(
        default=5.0,
        ge=0.05,
        le=30.0,
        description="整轮核查的最长等待上限（秒）；查址与逐网关核实共用该预算，并发核查各自计时",
    )

    @field_validator("queue")
    @classmethod
    def _queue_shape(cls, value: str) -> str:
        if not _QUEUE_RE.match(value):
            raise ValueError(
                "invalid queue name: 仅允许字母/数字开头，后接字母数字或 . _ -，最长 128"
            )
        return value
