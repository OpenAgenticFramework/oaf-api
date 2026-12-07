# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The document advertises the specialisations the installation actually has (oaf-api#570).

**The fault.** A live assistant build sent invented specialisations to ``createAgent`` and was
refused ``agent.specialisation_not_found`` **92 times** in one run. The refusal is handled -- the
assistant creates the agent without one -- so nothing failed, which is why it went unnoticed: 92
wasted round trips and a run log that reads like a fault.

The model only sees this field through the published document, so the five ids are enumerated there.
These tests keep that honest: an advertised id the installation does not serve would send the model
after something that cannot work, and a shipped id left unadvertised would leave the model guessing
the one thing it could have been told.
"""

import unittest

from oaf_api.m06_agents.specialisations import SPECIALISATIONS
from oaf_api.m06_agents.types import SPECIALISATION_IDS, CreateAgentRequest


class TheAdvertisedSpecialisations(unittest.TestCase):
    def test_the_advertised_specialisations_are_the_shipped_ones(self) -> None:
        """Equality, not containment: both directions are faults, in opposite ways."""
        self.assertEqual(SPECIALISATION_IDS, tuple(s.id for s in SPECIALISATIONS))

    def test_the_generated_schema_admits_an_id_and_a_null_and_refuses_an_invention(self) -> None:
        """Checked with a real validator, because an enum beside a nullable ``anyOf`` is an extra
        constraint rather than an alternative: listing only the five ids made an explicit
        ``null`` invalid, which is the assistant's own recovery path. **Both controls catch
        it** -- the readback compares against ``[*ids, None]`` -- but only this one says why it
        matters, by refusing the shape a caller would actually send.
        """
        from jsonschema import Draft202012Validator

        schema = CreateAgentRequest.model_json_schema()
        schema["$defs"] = schema.get("$defs", {})
        validator = Draft202012Validator(schema)
        for good in (
            {"name": "A", "specialisation": "coding"},
            {"name": "A", "specialisation": None},
            {"name": "A"},
        ):
            self.assertEqual(sorted(e.message for e in validator.iter_errors(good)), [], good)
        invented = {"name": "A", "specialisation": "customer-support-specialist"}
        self.assertTrue(
            list(validator.iter_errors(invented)),
            "the document admits an invented specialisation, so the model may send one",
        )

    def test_the_schema_carries_them_as_an_enum(self) -> None:
        """What the model is handed. Without this the field is an open string and the model fills
        it from the conversation, which is exactly what it did."""
        schema = CreateAgentRequest.model_json_schema()
        field = schema["properties"]["specialisation"]
        rendered = field.get("enum") or next(
            (branch.get("enum") for branch in field.get("anyOf", []) if branch.get("enum")), None
        )
        self.assertEqual(rendered, [*SPECIALISATION_IDS, None], field)

    def test_every_advertised_id_satisfies_the_field_s_own_bounds(self) -> None:
        """An id can be shipped, advertised, and still impossible to send.

        The equality control compares the two lists and says nothing about length, so a
        specialisation added with a 61-character id would be advertised by the document and refused
        by ``max_length=60`` -- the document promising something the model cannot use. The bounds
        are read from the field rather than repeated here, so changing one cannot leave this behind.
        """
        field = CreateAgentRequest.model_fields["specialisation"]
        bounds = {type(m).__name__: m for m in field.metadata}
        longest = getattr(bounds.get("MaxLen"), "max_length", 60)
        shortest = getattr(bounds.get("MinLen"), "min_length", 1)
        for advertised in SPECIALISATION_IDS:
            with self.subTest(advertised):
                self.assertGreaterEqual(len(advertised), shortest)
                self.assertLessEqual(len(advertised), longest)
                CreateAgentRequest(name="An agent", specialisation=advertised)

    def test_the_server_still_accepts_a_string_the_enum_does_not_name(self) -> None:
        """The accepted type is deliberately unchanged.

        Widening the domain refusal into a validation error would be a breaking change for a caller
        behaving correctly today, and ``agent.specialisation_not_found`` is still the right answer
        for an id this installation does not have. So this asserts the request MODEL admits it, and
        the endpoint's own refusal is what decides.
        """
        admitted = CreateAgentRequest(name="An agent", specialisation="not-a-specialisation")
        self.assertEqual(admitted.specialisation, "not-a-specialisation")

    def test_an_empty_or_overlong_specialisation_is_still_refused_by_the_model(self) -> None:
        """The bounds that were already there keep working beside the enum."""
        from pydantic import ValidationError

        for bad in ("", "x" * 61):
            with self.assertRaises(ValidationError):
                CreateAgentRequest(name="An agent", specialisation=bad)


if __name__ == "__main__":
    unittest.main()
