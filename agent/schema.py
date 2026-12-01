from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field, ValidationInfo, field_validator


class ThreatType(str, Enum):
    romance_scam = "romance_scam"
    crypto_investment_fraud = "crypto_investment_fraud"
    phishing = "phishing"
    fake_job = "fake_job"
    other = "other"
    not_threat = "not_threat"


class IndicatorKind(str, Enum):
    domain = "domain"
    wallet_prefix = "wallet_prefix"   # first 6-8 chars only, never a full address
    platform = "platform"             # app/site where first contact happened
    org_name = "org_name"             # fake company / "investment platform" name
    impersonated_brand = "impersonated_brand"  # real brand the scam copies; context only, never alerts


class Indicator(BaseModel):
    kind: IndicatorKind
    value: str = Field(min_length=2, max_length=80)

    @field_validator("value")
    @classmethod
    def normalize(cls, v: str, info: ValidationInfo) -> str:
        if info.data.get("kind") == IndicatorKind.impersonated_brand:
            return v.strip()  # display-only; keep "PayPal" as written
        v = v.strip().lower()
        for prefix in ("https://", "http://", "www."):
            v = v.removeprefix(prefix)
        return v.rstrip("/")


class Score(BaseModel):
    threat_type: ThreatType
    severity: int = Field(ge=1, le=5)
    indicators: list[Indicator] = Field(default_factory=list, max_length=10)
    rationale: str = Field(max_length=200)
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("rationale")
    @classmethod
    def short_rationale(cls, v: str) -> str:
        words = v.split()
        return " ".join(words[:25])

    @property
    def brands(self) -> list[str]:
        """Impersonated brands, deduped case-insensitively, in order."""
        seen, out = set(), []
        for i in self.indicators:
            if i.kind == IndicatorKind.impersonated_brand and i.value.lower() not in seen:
                seen.add(i.value.lower())
                out.append(i.value)
        return out

    @property
    def is_threat(self) -> bool:
        return self.threat_type != ThreatType.not_threat
