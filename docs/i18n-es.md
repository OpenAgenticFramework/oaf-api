# Spanish text: style note

Maintainer decision (2026-11-15): every Spanish string in OpenAgenticFramework uses the informal
**tú** and **neutral Latin American Spanish**. In this repository that means the email templates in
`src/oaf_api/m13_observability/templates/es/` and the Spanish values of `TEST_BODY`
(`m13_observability/email.py`) and `DEFAULT_SUBJECT` (`m13_observability/smtp.py`). The console's
catalogue follows the same note (oaf-ui `docs/i18n-es.md`).

## Rules

- **Tú, never usted.** `tu instalación`, `Abre este enlace`, `Si no fuiste tú`. A third-person `su`
  is fine only when it refers to a thing or a third party (`su espacio de trabajo` = the buyer's).
- **Simple past for something that already happened**, not the present perfect:
  `Te invitaron`, `Alguien pidió`, `tu contraseña no cambió`.
- **Accents and Spanish punctuation always:** `instalación`, `envío`, `¿…?`. The greeting is
  `Hola:` (colon, as in Spanish letters).
- **Gender-neutral wording for people** when it reads naturally: `una persona propietaria`,
  `quien opera el servidor`.
- Placeholders stay exactly as in the English template (`{link}`, `{buyer_name}`);
  `tests/m13/test_templates.py` compares them and rejects the off-style forms above.

## Term choices

| English | Use | Not |
|---|---|---|
| expires / expired | expira / expiró | caduca / ha caducado |
| add | agregar | añadir |
| contact (someone) | comunícate con | ponte en contacto con |
| you were invited | Te invitaron | Te han invitado |
| if it was not you | Si no fuiste tú | Si no has sido tú |
| your installation | tu instalación | su instalacion |
| the owner | una persona propietaria | el propietario |
| the server operator | quien opera el servidor | el operador |
| email address | dirección de correo | email |
| workspace | espacio de trabajo | tenant, inquilino |
