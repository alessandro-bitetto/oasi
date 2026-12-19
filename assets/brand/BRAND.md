# OASI brand guide

OASI (Open Agent-Service Integration) is an open protocol. Its identity is meant to be used by
anyone who implements or documents it, and to work in one ink before it works in colour.

Home: https://oasi.dev · Source: https://github.com/alessandro-bitetto/oasi

## The mark

A ring, an opening, a dot.

- The **ring** is the service, whole.
- The **opening** is the request: one declared point of access.
- The **dot** is the access granted. It is exactly the size of the opening, because a grant's
  permissions must equal the requested ones.

The mark is also the O of the wordmark, so name and symbol are one object.

### Geometry

Unit `u` is half the ring stroke.

| Measure | Value |
| --- | --- |
| Ring stroke | 2u |
| Dot radius | 1u |
| Clearance between dot and ring | 0.8u |
| Outer radius | 5.2u |
| Axis of the opening | 45°, upper right |
| Clear space | 2u on every side |

Below 24 px use the optical cut (`logo/svg/oasi-mark-16.svg`, `favicon/`): heavier ring, larger
dot, wider opening.

### Versions

| Version | Ground | Files |
| --- | --- | --- |
| Primary | Paper or white | `oasi-mark`, `oasi-wordmark`, `oasi-lockup` |
| Reverse | Ink or dark | `*-reverse` |
| Mono | Any single ink | `*-mono` (`currentColor`) |
| Avatar | Square, safe under a circular crop | `oasi-avatar` |

Do not rotate the mark, move or recolour the dot independently, close the opening, redraw the
wordmark in another typeface, or add effects.

## Colour

| Name | Hex | Use |
| --- | --- | --- |
| Ink | `#14211E` | Mark, text, dark grounds |
| Paper | `#F7F4EC` | Main ground |
| Sand | `#E9E1CE` | Surfaces, fills |
| Acqua | `#0B8F8C` | The dot; graphics and large type on Paper (3.6:1) |
| Acqua deep | `#08706E` | Text and links on Paper (5.4:1) |
| Acqua light | `#45D0C6` | The dot on Ink (8.8:1) |
| Amber | `#9A5B00` | Status `offered` |
| Terracotta | `#A63E26` | Status `denied` |
| Stone | `#5E6966` | Captions and `pending` |

Ink and Paper do almost everything. Acqua appears where there is access. Acqua on Paper does not
carry body text; use Acqua deep.

## Type

| Family | Role | Weights |
| --- | --- | --- |
| Outfit | Headings, wordmark | 500, 600 |
| Inter | Body text | 400, 500, 600 |
| IBM Plex Mono | Messages, identifiers, labels | 400, 500 |

All three are under the SIL Open Font License 1.1 and ship in `fonts/`. The wordmark is outlined
from Outfit SemiBold and needs no installed font.

## Protocol symbols

24 grid, 2 px stroke, square ends, `currentColor`. The filled dot has one meaning: access.

| Group | Symbols |
| --- | --- |
| Roles | `agent` (triangle), `host` (square), `service` (circle), `authority` (diamond) |
| Messages | `msg-service`, `msg-request`, `msg-decision` |
| Decision | `pending`, `offered`, `granted`, `denied` |
| Phase | `build`, `use` |
| Source | `native`, `inferred` |

The kit illustrates four decision states. Draft-01 also uses `approved`, `provisioning`, `verified` and `failed`. Use their names until dedicated symbols are available. The four symbols show an empty opening, dot outside the ring, dot
seated and cross in the opening. Reserve the dashed ring for historical materials.
States differ by shape first, colour second. In plain
text the roles can be written ▷ □ ○ ◇.

## Naming

Write **OASI** in capitals. On first mention give the full name, Open Agent-Service Integration.
Keep the hyphen in *Agent-Service* to make clear that the integration connects an agent to a service.
Avoid "OASI protocol" as a search phrase on its own: it is one letter from an unrelated project.

## Use by others

The brand files have no separate reuse terms yet. Font licenses are included with the respective families.
