# Brand assets

The static mark and wordmark in `index.html` reuse the paths already shipped in
`src/identity/brand-svg.ts`, matching the public [Agent Relay brand kit](https://agentrelay.com/brand).
They are fixed markup, never interpolated from an owner or provider response.

The semantic colors and message-tail radius tokens in `onboarding.css` follow
[the published brand stylesheet](https://agentrelay.com/brand.css) and
[theme reference](https://agentrelay.com/brand/theme), checked on 2026-12-18.
The dark surface, blue mark, light wordmark and primary action treatment match
the public site and Cloud sign-in surface. Primary button text uses the dark
ink token on the light primary token for accessible contrast.

Typography follows the public site's Inter body and Sora heading families.
The bundled Latin variable WOFF2 subsets were obtained from the site's public
font assets, so the example requires no remote font service or CSP exception:

- `inter-latin.woff2`: https://agentrelay.com/_next/static/media/586e57b3d60ee73a-s.p.woff2
- `sora-latin.woff2`: https://agentrelay.com/_next/static/media/f3f7e95f2dbc4fe4-s.p.woff2

Both fonts are distributed under the SIL Open Font License; the upstream license
texts are included alongside them. Missing glyphs fall back to the system sans-serif.
