# OASI brand kit

Read the [brand guide](BRAND.md) for sizing, colours, typography and how to label
protocol decisions. The name expands to Open Agent-Service Integration.

| Folder | Contents |
| --- | --- |
| [`logo/svg/`](logo/svg/), [`logo/png/`](logo/png/) | Mark, wordmark, lockup and avatar. The monochrome variants and small optical cut are SVGs. |
| [`favicon/`](favicon/) | Theme-aware SVG, ICO, touch icons and web manifest |
| [`social/`](social/) | Social preview in SVG (1280 × 640) and PNG (1774 × 887) |
| [`symbols/`](symbols/) | 16 individual symbols and the `oasi-symbols.svg` sprite |
| [`fonts/`](fonts/) | Outfit, Inter and IBM Plex Mono web fonts and licences |
| [`tokens/`](tokens/) | Colours and type settings in CSS and JSON |

## Use the lockup in a README

This example uses paths relative to the repository root and follows the reader's
preferred colour scheme.

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo/svg/oasi-lockup-reverse.svg">
  <img src="assets/brand/logo/svg/oasi-lockup.svg" alt="OASI, Open Agent-Service Integration" width="280">
</picture>
```
