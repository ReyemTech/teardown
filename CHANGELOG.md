# CHANGELOG

<!-- version list -->

## v0.8.0 (2026-12-08)

### Features

- Annotate MCP tools with safety hints
  ([`d1bd817`](https://github.com/ReyemTech/teardown/commit/d1bd817fb0f1ee6175b2b39420bee8cd74df9315))


## v0.7.1 (2026-12-04)

### Bug Fixes

- Close visual capture screening and budget gaps
  ([`b6c7dfb`](https://github.com/ReyemTech/teardown/commit/b6c7dfb49bda0dccd6aba3467f7839b4cb795903))

- Conservatively screen numeric-looking auth values
  ([`30250c1`](https://github.com/ReyemTech/teardown/commit/30250c1d6836972c2367d8b152afd5e9e2c29539))

- Disable page scripts in visual-only captures
  ([`7b42188`](https://github.com/ReyemTech/teardown/commit/7b42188fca1613e857c4d1756c92877dee5bc667))

- Keep browser capture on injected transport
  ([`63b7d4e`](https://github.com/ReyemTech/teardown/commit/63b7d4ee44da15f6caa3216d168626744207726e))

- Mark blocked local browser assets incomplete
  ([`1e55725`](https://github.com/ReyemTech/teardown/commit/1e55725d18248bdab3793e343a153f84efbd38cc))

- Mask visual metadata before browser rendering
  ([`a1cb75d`](https://github.com/ReyemTech/teardown/commit/a1cb75d7a1e30716e12e5f153dae9b8e4fd2eee2))

- Omit encoded browser archives in visual-only mode
  ([`ee898ec`](https://github.com/ReyemTech/teardown/commit/ee898ec34d10614b4c3896b9c6e725b6ca262a1d))

- Report fully budgeted visual captures
  ([`5582302`](https://github.com/ReyemTech/teardown/commit/558230286e6e86f677fa12a5aeda46290f3bf71d))

- Retain charset for visual material rechecks
  ([`3405ad7`](https://github.com/ReyemTech/teardown/commit/3405ad791ea82fccf34049418008aeadfb9e2e85))

- Retain safe visuals for token-bearing pages
  ([`276b6f3`](https://github.com/ReyemTech/teardown/commit/276b6f302f53aa7946fcc0f18bff50c92f3c3ba1))

- Screen authentication literals in visual scripts
  ([`44d9956`](https://github.com/ReyemTech/teardown/commit/44d9956b6f95ada5847ba6a45cce6d5b6913b618))

- Screen browser scripts separately from archive evidence
  ([`a704099`](https://github.com/ReyemTech/teardown/commit/a704099f5871f56546351dceaa78d18115036f8c))

- Screen commented JavaScript credential literals
  ([`971eae1`](https://github.com/ReyemTech/teardown/commit/971eae1e26949f9eb9e004656eb07311eb73f546))

- Screen decoded JavaScript for visual capture
  ([`684e10b`](https://github.com/ReyemTech/teardown/commit/684e10b72bd19cb04aba0712889a9bbc4bc3349c))

- Screen JavaScript numeric auth literals
  ([`2a9b27d`](https://github.com/ReyemTech/teardown/commit/2a9b27dc37f5e16a490ff64153a10bfe07ab2a19))

- Screen numeric authentication literals
  ([`7927525`](https://github.com/ReyemTech/teardown/commit/7927525bffdd09b9af2f951776f98b32d739b7e9))

- Screen parenthesized JavaScript credential literals
  ([`5a23d37`](https://github.com/ReyemTech/teardown/commit/5a23d37559025684c14065fc7e55609aacd7e7ff))

- Screen prefixed authentication flow literals
  ([`9b1117d`](https://github.com/ReyemTech/teardown/commit/9b1117d67fbd5628e9b4ee609cf75b01ae01872c))

- Screen prefixed credentials during visual capture
  ([`520547a`](https://github.com/ReyemTech/teardown/commit/520547a2216d22b02bdf92ab5254f5ca91c1d7a1))

- Screen rendered browser markup strictly
  ([`dabc6ee`](https://github.com/ReyemTech/teardown/commit/dabc6ee2924dab4a37a1daffb026194e1d595fca))

- Stop numeric auth screening at operators
  ([`8f60f07`](https://github.com/ReyemTech/teardown/commit/8f60f072e5a7a52b12020c42497917221ae8f38c))

- Withhold captures with blocked iframe navigations
  ([`4360636`](https://github.com/ReyemTech/teardown/commit/4360636bfbae91b9f27c84097b36ccf4375ad614))

- Withhold sensitive nonce navigation captures
  ([`2bf1ebd`](https://github.com/ReyemTech/teardown/commit/2bf1ebdb469a2639e74b8bc83a9c4c88a24ca9ef))

- Withhold visuals when masked metadata is renderable
  ([`3923dfb`](https://github.com/ReyemTech/teardown/commit/3923dfb4888f9d5b1c26fde53a6bd43b78b4f57d))


## v0.7.0 (2026-12-03)

### Bug Fixes

- Allow bounded browser requests to overlap
  ([`0ce458d`](https://github.com/ReyemTech/teardown/commit/0ce458d90e9eb267f23af960a289bee71a429169))

- Block browser websockets and encoded evidence secrets
  ([`189fa7e`](https://github.com/ReyemTech/teardown/commit/189fa7eb630af6a6608b0b951630c773d3c88480))

- Block sensitive browser request headers
  ([`68dc218`](https://github.com/ReyemTech/teardown/commit/68dc2183909baee4ca2665c772a705f3570a3ecb))

- Block sensitive crawler redirect destinations
  ([`eabad6b`](https://github.com/ReyemTech/teardown/commit/eabad6beb8724ec49f8b38614899d3fdc0b3f68d))

- Bound and sanitize forensic evidence capture
  ([`7a0a27e`](https://github.com/ReyemTech/teardown/commit/7a0a27e417ea5849ef987d92e83256c27608e0d7))

- Bound decompression and honor robots rules
  ([`92ee233`](https://github.com/ReyemTech/teardown/commit/92ee23358b7ca6e383366180dff1df6ce707fcea))

- Bound evidence archives and align report paths
  ([`413a79f`](https://github.com/ReyemTech/teardown/commit/413a79ff8bf1f13ac54e32222b5f13443045b93a))

- Bound evidence inspection and tolerate malformed links
  ([`069ca0f`](https://github.com/ReyemTech/teardown/commit/069ca0fc5d58660eee3dfb02fa11f1419a86ce0b))

- Close evidence isolation gaps
  ([`564ff65`](https://github.com/ReyemTech/teardown/commit/564ff6570813b8dce023c28c1b4f74d59045c711))

- Distinguish evidence inspection limits from secrets
  ([`96addc9`](https://github.com/ReyemTech/teardown/commit/96addc96061f5df81edb81b33f60294ebc69a658))

- Guard browser redirects and quoted credentials
  ([`5eead59`](https://github.com/ReyemTech/teardown/commit/5eead59ef74af676b4f3e53ad286a270f399c51d))

- Guard popup requests and evidence redirects
  ([`2726f8a`](https://github.com/ReyemTech/teardown/commit/2726f8accb67fe67c4b5eaa272e6b103d675f8a7))

- Inspect browser frames before evidence capture
  ([`f6ee4f7`](https://github.com/ReyemTech/teardown/commit/f6ee4f7e4c0442c75f08b32a3a5c235b745b24a5))

- Inspect compressed bodies before archiving
  ([`1036811`](https://github.com/ReyemTech/teardown/commit/103681177ae4eb7a0aab845609af92effe2f417f))

- Keep credentialed requests out of evidence
  ([`44ef4e9`](https://github.com/ReyemTech/teardown/commit/44ef4e9863a08202e6c845aa0b73e80ddff60456))

- Keep evidence capture anonymous and complete
  ([`8f907d4`](https://github.com/ReyemTech/teardown/commit/8f907d4b0e5283830efb20d78e81eb392b31da3d))

- Omit populated credential inputs from evidence
  ([`6c77726`](https://github.com/ReyemTech/teardown/commit/6c777260863c566e490de7ba28806d6062730536))

- Screen autocomplete and shadow-root credential inputs
  ([`b2127c2`](https://github.com/ReyemTech/teardown/commit/b2127c23d1a5bfc06fead67ee7f976feb5dd6580))

- Screen browser frames before saving visual evidence
  ([`8f8c428`](https://github.com/ReyemTech/teardown/commit/8f8c4283d64aa142e09bb6c287d049e8c2233a3e))

- Screen decoded HTML entities before evidence retention
  ([`7115f5c`](https://github.com/ReyemTech/teardown/commit/7115f5c51a6a5c7204a12b6805183d2e3f5b0316))

- Screen decoded source maps and honor safe page bases
  ([`68eb0ec`](https://github.com/ReyemTech/teardown/commit/68eb0ec3020d8e2173a5fe232e6b594fb5d50696))

- Screen shadow DOM and SVG browser evidence
  ([`b699be2`](https://github.com/ReyemTech/teardown/commit/b699be2cde2fdaa977c23e8fd0c3ea5ca4a22249))

- Stream browser evidence within byte limits
  ([`489ce7d`](https://github.com/ReyemTech/teardown/commit/489ce7d9b9c54aff98b141b1ab9c947b9d6cc512))

### Documentation

- Restore README images for private repository
  ([`4120cf3`](https://github.com/ReyemTech/teardown/commit/4120cf31eeab5fad4ee5f61fac6b474b1710f1a1))

### Features

- Preserve bounded evidence bundles for scans
  ([`443bd18`](https://github.com/ReyemTech/teardown/commit/443bd18c480b0521960f2a84f4c78f9e03407533))

### Testing

- Isolate scan evidence under temporary data home
  ([`91c92be`](https://github.com/ReyemTech/teardown/commit/91c92bef628482d9826660fadebd4102780af42c))

- Make WARC budget payload deterministic
  ([`6d700e0`](https://github.com/ReyemTech/teardown/commit/6d700e0e2a808009bdfcc94a9baac077eb1b5434))


## v0.6.1 (2026-11-18)

### Bug Fixes

- Remove domain references and document MCP setup
  ([`9858e82`](https://github.com/ReyemTech/teardown/commit/9858e8231533d34a1d87c8fce850c195163070ce))

### Chores

- Add trusted release recovery dispatch
  ([`2bab6c4`](https://github.com/ReyemTech/teardown/commit/2bab6c4de4cc832e7a436ca49842ebf15af18695))

- Prepare package metadata and skip docs releases
  ([`a8395a1`](https://github.com/ReyemTech/teardown/commit/a8395a1f3fc7cdf1509b3e72c0ea7376c509665e))

### Documentation

- Make package readme render on PyPI
  ([`0664463`](https://github.com/ReyemTech/teardown/commit/06644632217f2dfd2bebce90eeee9913cc08def8))

- Prepare public project documentation
  ([`721d892`](https://github.com/ReyemTech/teardown/commit/721d892760fd8284f181047d7274e45c92e21e21))


## v0.6.0 (2026-11-17)

### Features

- Report source-map API intelligence
  ([`afe2d13`](https://github.com/ReyemTech/teardown/commit/afe2d134e9f422e837936706d8361f256177d7dd))


## v0.5.0 (2026-11-17)

### Features

- Expose hosting evidence and retain source maps
  ([`2796b0c`](https://github.com/ReyemTech/teardown/commit/2796b0c8a1d22d0991927908c7034ebcf72e4f18))


## v0.4.0 (2026-11-17)

### Features

- Add approximate Geo-IP attribution
  ([`b0b75f6`](https://github.com/ReyemTech/teardown/commit/b0b75f60516882009d162bf80764d068eed28e64))


## v0.3.0 (2026-11-17)

### Features

- Add DNS and network attribution
  ([`1961437`](https://github.com/ReyemTech/teardown/commit/19614370a315c004a09e46117cc32f0868b87a45))


## v0.2.0 (2026-11-17)

### Features

- Add terminal progress and scan history
  ([`889b180`](https://github.com/ReyemTech/teardown/commit/889b18075f9274d474ac49df97d00326154897a7))


## v0.1.2 (2026-11-17)

### Bug Fixes

- Support uvx tech-teardown and automate releases
  ([`fdff9c0`](https://github.com/ReyemTech/teardown/commit/fdff9c0e23d526e9981bd736784362bd75750e38))


## v0.1.1 (2026-11-17)


## v0.1.0 (2026-11-17)

- Initial Release
