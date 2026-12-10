# The demo's sample data and where it comes from

The demo (plan M9c, `docker compose -f compose.demo.yaml up`) shows findings at once and makes no request off the
machine. For that it carries two kinds of files, under `demo/` beside this one:

- `sboms/`: two SBOMs of spring-petclinic, which each start uploads as the sample service's three deploys;
- `feeds/`: a recording of what three vulnerability sources answered to the requests the demo's start makes.
  `feeds/index.json` lists each answer: its request (method, URL and the SHA-256 of the request's body), its status,
  its content type, and the SHA-256 and length of its body, which is kept as `feeds/bodies/<sha256>.json`.

This file names, for each of these files, its source, its URL, when it was recorded, and its licence or terms. Every
body is kept byte for byte as its source served it. The recording is the vulnerability data of its date, not of
today: the demo never refreshes it.

## The recording

- Recorded on 2026-12-05 (`2026-12-05T12:45:10Z`) by `DemoSnapshotRecordTest`, through the server's own fetcher.
- 430 answers, each in a file of its own: 5,301,516 bytes in all (5.1 MiB; the tests allow at most 16 MiB).
- Sources: CISA's catalog of known exploited vulnerabilities, OSV (GitHub's advisories only) and the NVD's API. EUVD,
  ENISA's dump of exploited vulnerabilities and the two GitHub histories are left out of the demo.

To record again, from the repository's root, with Docker running and the network on (about half an hour or more,
mostly the waits the NVD asks for between requests without an API key):

    mvn -o -q verify -Dtest=DemoSnapshotRecordTest -Dwitnyx.demo.record=true -Dsurefire.failIfNoSpecifiedTests=false

It writes `feeds/` again. Before committing it, check that every host is `api.osv.dev`, `services.nvd.nist.gov` or
`www.cisa.gov`, that every OSV record (`/v1/vulns/<id>`) is a GitHub advisory (its ID starts with `GHSA-`), that every
answer is JSON, that the bodies hold at most 16 MiB in all, and that `OldNameTest` passes; `FeedSnapshotTest` and
`DemoSnapshotTest` check most of this. Then update the date, the counts and the tables of this file, and the date in
the README.

## spring-petclinic: the two SBOMs

- Source: spring-petclinic, <https://github.com/spring-projects/spring-petclinic>, under the Apache License 2.0
  (<https://www.apache.org/licenses/LICENSE-2.0>).
- `sboms/petclinic-a.cdx.json`: deploy A, commit `702747f4330073c6f73fbec426e0e0dcdaa2c33d` of 2022-02-23
  (Spring Boot 2.6.3).
- `sboms/petclinic-b.cdx.json`: deploy B, commit `1db99dbb58f670ef8e39e9f1edf134b21ce919d6` of 2022-05-19
  (Spring Boot 2.7.0).
- Made on 2026-12-05 at each commit by the CycloneDX Maven plugin 2.9.3, the newest release on Maven Central that day,
  and copied unchanged from `target/bom.json`:

      mvn -q org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeBom -DoutputFormat=json -DincludeTestScope=false

  They list petclinic's dependencies, with the licence each one declares, and hold none of their code.

## CISA's Known Exploited Vulnerabilities catalog

- Source: the Cybersecurity and Infrastructure Security Agency (CISA),
  <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>.
- Recorded on 2026-12-05: 1 file, 1,915,270 bytes.
- Licence: CC0 1.0 Universal (<https://creativecommons.org/publicdomain/zero/1.0/>). The demo shows no CISA logo and
  no DHS seal.

| File | Request |
| --- | --- |
| `feeds/bodies/ae395f250f83324e35fc64c4622d654a16646d6e0de9db652c7c74efc796d7e6.json` | `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |

## GitHub Advisory Database, through OSV

- Source: GitHub's advisories (IDs starting with `GHSA-`) from the GitHub Advisory Database
  (<https://github.com/github/advisory-database>), as OSV's API, <https://api.osv.dev>, serves them. Only GitHub's
  advisories are recorded: OSV's other sources have terms of their own.
- Recorded on 2026-12-05: 145 files, 1,274,464 bytes. 2 are OSV's answers to the batch query of each
  production deploy's package URLs, which hold only the IDs and modified times of the matching advisories, all of
  them GitHub's; 143 are the advisories.
- Licence: CC-BY 4.0 (<https://creativecommons.org/licenses/by/4.0/>). The GitHub Advisory Database's own words:
  "This project is licensed under the terms of the CC-BY 4.0 open source license." Its full terms:
  <https://docs.github.com/en/github/site-policy/github-terms-for-additional-products-and-features#12-advisory-database>.
- Attribution: the advisories below are from the GitHub Advisory Database,
  <https://github.com/github/advisory-database>, under CC-BY 4.0, recorded as OSV served them, unmodified.

### OSV's batch queries

| File | Request |
| --- | --- |
| `feeds/bodies/ddb2e4b5004b8b5570dac9efc62e8bc6f253cbe5f7c20c4fd4e56bc9fddd6adf.json` | `POST https://api.osv.dev/v1/querybatch` |
| `feeds/bodies/91537375c3faa17e7abd9518a4115b9d54c8cc9fcbd2b71d8dfa90685afa191c.json` | `POST https://api.osv.dev/v1/querybatch` |

### The advisories

| File | Request |
| --- | --- |
| `feeds/bodies/1db1e81a4bddf87c3477394e169e76c316ec3f4b290144b93d4b2cace54c7f22.json` | `GET https://api.osv.dev/v1/vulns/GHSA-22wj-vf5f-wrvj` |
| `feeds/bodies/dec679cada2e94fc085db685bc34fe02ff62f679a69725b307bb3eca4775876f.json` | `GET https://api.osv.dev/v1/vulns/GHSA-23hv-mwm6-g8jf` |
| `feeds/bodies/2136e4cfa913c75a3dcc59b16b360870b1f5897af1e0ba5dc47c70e376e05de6.json` | `GET https://api.osv.dev/v1/vulns/GHSA-24rp-q3w6-vc56` |
| `feeds/bodies/68cf45f855660fa5ccbae4fcd62276dfa7e78c607feb0b4ea73195453e9944d4.json` | `GET https://api.osv.dev/v1/vulns/GHSA-25qh-j22f-pwp8` |
| `feeds/bodies/f4efc1df419eed166b2773f39179ddb25349ec806c0d513cc0dbed54768710aa.json` | `GET https://api.osv.dev/v1/vulns/GHSA-25xr-qj8w-c4vf` |
| `feeds/bodies/711de4ea83d55449ff09892911e0fd8a558836a752f5f214c3c2c1a42c4336fb.json` | `GET https://api.osv.dev/v1/vulns/GHSA-27hp-xhwr-wr2m` |
| `feeds/bodies/342fb6dfa8a556665f7011ef59d3ac7761813bda41d1d6e4a4c0b528fa82d025.json` | `GET https://api.osv.dev/v1/vulns/GHSA-2rmj-mq67-h97g` |
| `feeds/bodies/18699d02c5d0eb3167e8801f956af318ac5724d5f95f1b4dbb137363ae479285.json` | `GET https://api.osv.dev/v1/vulns/GHSA-2wrp-6fg6-hmc5` |
| `feeds/bodies/385fb5c1b66648049f889c45481fb9659011ec8c1b3cef38d5c49347c31669ce.json` | `GET https://api.osv.dev/v1/vulns/GHSA-36p3-wjmg-h94x` |
| `feeds/bodies/6a987a49c6718820448bee3c2798c4eba5dd84b13e6995223f78d42de648b745.json` | `GET https://api.osv.dev/v1/vulns/GHSA-3chg-m5w7-qfv5` |
| `feeds/bodies/98601a8a4fa4f8437899b1e06b2c2148e3ae55285fd1b2eaea9a653877c5054a.json` | `GET https://api.osv.dev/v1/vulns/GHSA-3mc7-4q67-w48m` |
| `feeds/bodies/991f8f906691df9c9d74336e1aff62ef0cedd77a76b65167cba5dcfe72e09279.json` | `GET https://api.osv.dev/v1/vulns/GHSA-3wrr-7qpf-2prh` |
| `feeds/bodies/089e30fad4749ddfb235ea49988a440b05ff98f332a89e3e8898e93094184e6f.json` | `GET https://api.osv.dev/v1/vulns/GHSA-42wg-hm62-jcwg` |
| `feeds/bodies/1a9d1803a60133c8017b34d40f12c121f37a8f24b12bf1c536daeb509921fb57.json` | `GET https://api.osv.dev/v1/vulns/GHSA-45hx-wfhj-473x` |
| `feeds/bodies/452dc0965539215d8674e4f105d3eb180e8dfb7c72db3423cb0f35addbade5da.json` | `GET https://api.osv.dev/v1/vulns/GHSA-4773-3jfm-qmx3` |
| `feeds/bodies/277676e1a8d4386156a6814c937d53cec5c4ec7d87a0f40f2e243c48d3cbcca4.json` | `GET https://api.osv.dev/v1/vulns/GHSA-4gc7-5j7h-4qph` |
| `feeds/bodies/ea26784f38526fa3744e0cbf0b171328f4912d1fbcbb5abcda2c27152152b969.json` | `GET https://api.osv.dev/v1/vulns/GHSA-4j3c-42xv-3f84` |
| `feeds/bodies/c6347e9f6a2f63c97f484dff15dcbe367ab57ba32ffc383339018a245dc63996.json` | `GET https://api.osv.dev/v1/vulns/GHSA-4wp7-92pw-q264` |
| `feeds/bodies/84d8c58eba84037e72f664e664f62c22e546887b51e00709857c6816d9f35760.json` | `GET https://api.osv.dev/v1/vulns/GHSA-4wrc-f8pq-fpqp` |
| `feeds/bodies/a9483695898f7dc3623be0f3b019a611c96a36566a05abad5ae835fa76eb5d07.json` | `GET https://api.osv.dev/v1/vulns/GHSA-549f-4rpc-3rw9` |
| `feeds/bodies/dfbe05a10812caaca62a9347be726b3cadc1568178541520c3dde7d7b76b3a0e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-558x-2xjg-6232` |
| `feeds/bodies/83475aac4de06405f74154f67e4e41e287e4bdcfc42312c9d8c095ba539f329c.json` | `GET https://api.osv.dev/v1/vulns/GHSA-562r-vg33-8x8h` |
| `feeds/bodies/c7d0ac770fdea67f914bfbdf2d1d8b555d698810de69fa249d448e4586138bc3.json` | `GET https://api.osv.dev/v1/vulns/GHSA-563x-q5rq-57qp` |
| `feeds/bodies/1a3eef49b54c3a7e815dd90549d48750bc72cc4e20d22f64a8ec72b2dbbc3261.json` | `GET https://api.osv.dev/v1/vulns/GHSA-564r-hj7v-mcr5` |
| `feeds/bodies/feef264104eba45b724186d00709467aa69148e77e18270e48ce195fe680ca1f.json` | `GET https://api.osv.dev/v1/vulns/GHSA-56v8-86gj-66jp` |
| `feeds/bodies/5fd3404503d1c9fc4c4f4873a3b1437af437e2809b0ee144a062b8c9aa6a472a.json` | `GET https://api.osv.dev/v1/vulns/GHSA-57j2-w4cx-62h2` |
| `feeds/bodies/fb51b997d1c61e6f01ff44039e1faa8ca6dcad1d3088f2f5d3a86b0c2a66c38b.json` | `GET https://api.osv.dev/v1/vulns/GHSA-5gvw-p9qm-jgwh` |
| `feeds/bodies/683c5314a2ea2bf5ece10d3403abd8563b2783cbe67ada0451c25f37473c1c5f.json` | `GET https://api.osv.dev/v1/vulns/GHSA-5j33-cvvr-w245` |
| `feeds/bodies/f31992cb825ddc13f5f8fe539d655d1aef13b539c42e3c285f9889044f357e13.json` | `GET https://api.osv.dev/v1/vulns/GHSA-5jmj-h7xm-6q6v` |
| `feeds/bodies/0ae508dff5f3fd2c519425c3443f24f98eaf1abad2c4efc1fc19fbce8b560dd3.json` | `GET https://api.osv.dev/v1/vulns/GHSA-5m4m-73w9-8433` |
| `feeds/bodies/fc7e3aae2026fae7599bd1f4f08fde996e704739b2a0d5c156576f38be9788b0.json` | `GET https://api.osv.dev/v1/vulns/GHSA-5m62-pw8w-7w9f` |
| `feeds/bodies/167b15a8911d4b087f076c8166f64d6bc287a70ab7997fd2986d2bb355771b18.json` | `GET https://api.osv.dev/v1/vulns/GHSA-5mp6-jrq3-r938` |
| `feeds/bodies/998a87d602b04f96201e2ae081d99a9a6bf11eeb8316a68e6a2f2216423f5c0f.json` | `GET https://api.osv.dev/v1/vulns/GHSA-5v3h-fjv2-54fg` |
| `feeds/bodies/cebaa2bf1ca1cbd55350f49e26a931645b0b3546eae7a7dbd50cac53900da4b4.json` | `GET https://api.osv.dev/v1/vulns/GHSA-5vpf-xvv7-c8vh` |
| `feeds/bodies/bf21a130c38e24ab000af1b17bfe2e636eac3d22bc5d3ab8ae138b5dabcb2072.json` | `GET https://api.osv.dev/v1/vulns/GHSA-659m-px2c-25wj` |
| `feeds/bodies/ee70414af899f35b863abe82ae309c40a953e88b9045c3be1b2cbb34448fe4ea.json` | `GET https://api.osv.dev/v1/vulns/GHSA-673j-qm5f-xpv8` |
| `feeds/bodies/76efd6807e751019e26cd26ad83ae1311f6b79e6a085863d116405bae955c6e5.json` | `GET https://api.osv.dev/v1/vulns/GHSA-6hcq-hmm3-jj3c` |
| `feeds/bodies/1ce7145f21ed137871ce604dcd67e5e144b78c2056acedbadf523a1a84eab57f.json` | `GET https://api.osv.dev/v1/vulns/GHSA-6p4f-wcwh-5vvm` |
| `feeds/bodies/6212b1329f2e007e6d06deae1a81af3671570acb4296cebe8596e8c709e38381.json` | `GET https://api.osv.dev/v1/vulns/GHSA-6v67-2wr5-gvf4` |
| `feeds/bodies/f89d0a1adecf62d3e9a97dcfc5523645fa89611b923e5f4884c79f07501654f3.json` | `GET https://api.osv.dev/v1/vulns/GHSA-727h-hrw8-jg8q` |
| `feeds/bodies/b9bd6f5ca2473465b6ab8072b18511a40f80a97751900d7d3fa793ac6f822214.json` | `GET https://api.osv.dev/v1/vulns/GHSA-72pg-x5f8-j25j` |
| `feeds/bodies/e7427bba6f60e20ba19adea337145e95676a64305b3461450af94f2533b02299.json` | `GET https://api.osv.dev/v1/vulns/GHSA-775g-4xr8-78h8` |
| `feeds/bodies/c4273e6b3144770def7633f257781ba942fb5573468f76148626d3d0a8dfcf5c.json` | `GET https://api.osv.dev/v1/vulns/GHSA-7895-gffq-w6jq` |
| `feeds/bodies/6ecd6a60608a34c69d76eebf0e5d7b9aeb856515d223bcb2a932b1ecb8b8981b.json` | `GET https://api.osv.dev/v1/vulns/GHSA-7hhh-6rmp-j9qf` |
| `feeds/bodies/a662e5b475c6d314be887fdf9ee5ce42fe5baf7817382181c671b7f99afc1b8a.json` | `GET https://api.osv.dev/v1/vulns/GHSA-7jqf-v358-p8g7` |
| `feeds/bodies/cb5ac367ad4072b45c305166cb79a9f36e54f99ec41a824f849deca1f1b2f929.json` | `GET https://api.osv.dev/v1/vulns/GHSA-7phw-cxx7-q9vq` |
| `feeds/bodies/27cd681eb1c4cd8c9ccedbe80d2ff03c36538d78093c0becdd365ed0dc067042.json` | `GET https://api.osv.dev/v1/vulns/GHSA-7rpj-hg47-cx62` |
| `feeds/bodies/cb1f71e8fa733744a3b3e505ecb58ffd14465b5ae576c2e862583c915dca64d2.json` | `GET https://api.osv.dev/v1/vulns/GHSA-7w75-32cg-r6g2` |
| `feeds/bodies/5b8772a25a44170c706cf4179008acff685dcf90f9217788ea0bbc0d14d3e6cc.json` | `GET https://api.osv.dev/v1/vulns/GHSA-83qj-6fr2-vhqg` |
| `feeds/bodies/88256df0d829d1dd5d33fc34e80c6ab45f2bb780e504280c472f6e1ce74dc837.json` | `GET https://api.osv.dev/v1/vulns/GHSA-957g-f97v-vppc` |
| `feeds/bodies/30e4958b02035b16772393157d1892d18dd1e00586d6de0d70d9182ec45d533e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-98qh-xjc8-98pq` |
| `feeds/bodies/b1471ff1dae7eb75a52e772948daf2d972a09fec0496cf7a9805968fb91d808e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-98wm-3w3q-mw94` |
| `feeds/bodies/550fbf019128407f88b34488fea1312d4ea4127dec3b7c88bfcbf41ccf13bfc2.json` | `GET https://api.osv.dev/v1/vulns/GHSA-9cmq-m9j5-mvww` |
| `feeds/bodies/a039a36fcf9d386beb7450090756533150e19a08a1e37c5dac2840a4d6b4f9b3.json` | `GET https://api.osv.dev/v1/vulns/GHSA-9f52-rjqv-25qv` |
| `feeds/bodies/a2a8e45ab910396bb58d5395c6fa64565705c6cec5ac5b00bc5639b47a922a19.json` | `GET https://api.osv.dev/v1/vulns/GHSA-9fw2-h3hf-293r` |
| `feeds/bodies/f566d4a959425623376011f3fd335c5160ce3a48deeebeef81db19ccde80c37d.json` | `GET https://api.osv.dev/v1/vulns/GHSA-9m3c-qcxr-9x87` |
| `feeds/bodies/a26e7a882cd0a9f726ba48a9437a104e2823a244f0a128271f96f61af757acb1.json` | `GET https://api.osv.dev/v1/vulns/GHSA-9m89-8frq-c98c` |
| `feeds/bodies/056910ff3a82100c84f6fc49244297be63c94fc08c3500df5d6c3656e1fb3e2e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-9w3m-gqgf-c4p9` |
| `feeds/bodies/f45ac0e727cdfa04d23937263600b5ef4938b513480954873760faca2426e50f.json` | `GET https://api.osv.dev/v1/vulns/GHSA-9xv2-5v5q-p794` |
| `feeds/bodies/67806a081f029ce7ee1b27e9b6e45af7656f27f2f3d41cc1e6534831dc41b89c.json` | `GET https://api.osv.dev/v1/vulns/GHSA-c4r9-r8fh-9vj2` |
| `feeds/bodies/969c7c3498b1f2617743bf7b1f2c191fe29a4f6a469dd1dfd01df1d6d14ccf8c.json` | `GET https://api.osv.dev/v1/vulns/GHSA-c9ph-gxww-7744` |
| `feeds/bodies/e515c03ae8c044e4862b5b8e23be2408cdc7b89dc692baabbbea0782206cf213.json` | `GET https://api.osv.dev/v1/vulns/GHSA-ccgv-vj62-xf9h` |
| `feeds/bodies/1d42ee887065628a70b9b6098f92209e80afe1e55866ad82cdc93d01a156d78e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-cjpg-rgq5-fr37` |
| `feeds/bodies/177a5cab03596694acdd5e349c066da6c571df8d3258fda64462a40981959265.json` | `GET https://api.osv.dev/v1/vulns/GHSA-cx7f-g6mp-7hqm` |
| `feeds/bodies/e25c6c1856f3fa22e4cabdcb035032a226de33899d1858023f6e833485879080.json` | `GET https://api.osv.dev/v1/vulns/GHSA-cxp5-3px4-pw24` |
| `feeds/bodies/f75c00d9158ae8a23004fe1da95c0392201a3f6474335c63b4a32f726b1f67ae.json` | `GET https://api.osv.dev/v1/vulns/GHSA-fccv-jmmp-qg76` |
| `feeds/bodies/bbe494c3fdd86edd3aa3b97b3d9fb8c1eb9816d33736a029423216e9aae7b0fe.json` | `GET https://api.osv.dev/v1/vulns/GHSA-fpj8-gq4v-p354` |
| `feeds/bodies/04f081137b6690a122766ff2317ba8b91507764da0e1760bfd05a191c687f6b5.json` | `GET https://api.osv.dev/v1/vulns/GHSA-fv25-8xcx-gqjc` |
| `feeds/bodies/1df154f37484941f9757650ffffa27ee0c55762a6bfd88a8bef3c7f5975db267.json` | `GET https://api.osv.dev/v1/vulns/GHSA-g3pr-3p32-fp23` |
| `feeds/bodies/d45d15250d1185d5b994a7bf91c19bb902870cb5fd638690917ac5d3b2350326.json` | `GET https://api.osv.dev/v1/vulns/GHSA-g5h3-w546-pj7f` |
| `feeds/bodies/dde38f02affdcf0bee49772aedc41019f151148418c17662af7b95ac7cc43cef.json` | `GET https://api.osv.dev/v1/vulns/GHSA-g5mm-vmx4-3rg7` |
| `feeds/bodies/1ec4c10cf18462b043f2edf0e267912120122ebdcf863b9cc07e7c8a4321ab18.json` | `GET https://api.osv.dev/v1/vulns/GHSA-g5vr-rgqm-vf78` |
| `feeds/bodies/b63628742cc76f381eb440adeba18c4c100327a00e27fa5fdeaacbf1e87d8801.json` | `GET https://api.osv.dev/v1/vulns/GHSA-g8pj-r55q-5c2v` |
| `feeds/bodies/2fad65d6be400a323f86ac10fe4f0fa3bc8f43fe71ec3bff45ae1a7cf8aed2ef.json` | `GET https://api.osv.dev/v1/vulns/GHSA-gcx9-497g-6cp6` |
| `feeds/bodies/f2471daf90f675c3f263a109a67c3c56b9aa8239d3f06798e25f1c27041524f5.json` | `GET https://api.osv.dev/v1/vulns/GHSA-ggg2-9786-hwc8` |
| `feeds/bodies/da5b0439142c6ab0c75741b801790a4db7f98582df62d17eb553524155462151.json` | `GET https://api.osv.dev/v1/vulns/GHSA-gqp3-2cvr-x8m3` |
| `feeds/bodies/56d6d38dfaae857c0ec931ba85c794a86e8dc74ec83b0a0e9b23364b4f1ac5ed.json` | `GET https://api.osv.dev/v1/vulns/GHSA-gx5v-xp9w-j4cg` |
| `feeds/bodies/5a2189e8970ab1c5803b7174b33209c062e02e3d0f0982b0a01faa1c1d25d22c.json` | `GET https://api.osv.dev/v1/vulns/GHSA-gx83-3vf8-gh7j` |
| `feeds/bodies/a515fdcee4359a619f610c0e864f5abd6ae8f6045662627ad084c69318ef15ec.json` | `GET https://api.osv.dev/v1/vulns/GHSA-h2fw-rfh5-95r3` |
| `feeds/bodies/7148c6890335bf2a4be125558130af1a193cfe8525f1b514eaf580cd66f957f6.json` | `GET https://api.osv.dev/v1/vulns/GHSA-h376-j262-vhq6` |
| `feeds/bodies/bbbccd6b8af9a05542a444fa66486f5857001fdf3835614f42d652ed4f54ea7e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-h3gc-qfqq-6h8f` |
| `feeds/bodies/9568105747e116b7464f54c8f90cc1f9a63ef4d51ac2457fba08f541bd887166.json` | `GET https://api.osv.dev/v1/vulns/GHSA-h3qp-gqrc-q736` |
| `feeds/bodies/18cd1b42b308c23dcb5989bd61f648fa40fb2fa3686faa2a2ac0d3352b4b6691.json` | `GET https://api.osv.dev/v1/vulns/GHSA-h3x4-894j-xpx5` |
| `feeds/bodies/d5dde5501ac515a3a1943553a7fa655bcf1549caec209c9aaca51bbba8dcbac5.json` | `GET https://api.osv.dev/v1/vulns/GHSA-h46c-h94j-95f3` |
| `feeds/bodies/128688838000c38593912942c58132b2a9dde5891ab93279c4980ba1c8300704.json` | `GET https://api.osv.dev/v1/vulns/GHSA-h6fc-48rj-7qqh` |
| `feeds/bodies/22f20b990948ad641a590f4ad3dfd8ee58a8d01ecc3dd26e0e4d977a37959154.json` | `GET https://api.osv.dev/v1/vulns/GHSA-h792-v28v-ppgr` |
| `feeds/bodies/edac325bdaffc9de47ad05f6e06ab4054b597cfe40628b5369ac3f6f7d55d16d.json` | `GET https://api.osv.dev/v1/vulns/GHSA-hfrx-6qgj-fp6c` |
| `feeds/bodies/507faab400da8a897b7c83197a83ffca2226e8a4a2c698e0bf9700dfdf7fa7b6.json` | `GET https://api.osv.dev/v1/vulns/GHSA-hgj6-7826-r7m5` |
| `feeds/bodies/42faa41f8ccb2d48d1211b877c60f117ff8163ae091c4a15e42e8fe47b9bdce4.json` | `GET https://api.osv.dev/v1/vulns/GHSA-hgjh-9rj2-g67j` |
| `feeds/bodies/98dfdef0d18dd482b9857fe46d562f8193fd7f8fc83d434b2e6037a2b6b278e2.json` | `GET https://api.osv.dev/v1/vulns/GHSA-hgrr-935x-pq79` |
| `feeds/bodies/f390e9be2478690e4392630f9fcdcefd3444c4c3cb3af5af65716eea711a370d.json` | `GET https://api.osv.dev/v1/vulns/GHSA-hh26-6xwr-ggv7` |
| `feeds/bodies/e1d7e62ea8e5a9008fc8d89a99f13ef69a07b280678bc00f2bcf78bdc75ef7b3.json` | `GET https://api.osv.dev/v1/vulns/GHSA-hhhw-99gj-p3c3` |
| `feeds/bodies/93ef438850ff3a728c6142f89370b487ee0a7f3873121032ec11479cfd742780.json` | `GET https://api.osv.dev/v1/vulns/GHSA-j3rv-43j4-c7qm` |
| `feeds/bodies/879b789e306ccb4ad43e8880a783db38343420a27b735b40f210c278fa8a126f.json` | `GET https://api.osv.dev/v1/vulns/GHSA-jhq6-gfmj-v8fx` |
| `feeds/bodies/8794481f1681e23212dd50b89b07c4c2d93b7dfc92efaaf23889cc0fa298361b.json` | `GET https://api.osv.dev/v1/vulns/GHSA-jjfh-589g-3hjx` |
| `feeds/bodies/177f62556b0fead6ed47b6e09f8183e78e3a22549fc728dc4f679c13726dbd08.json` | `GET https://api.osv.dev/v1/vulns/GHSA-jjjh-jjxp-wpff` |
| `feeds/bodies/2ea04e3a2d0ef008c6e15499f044980e111c7c2acbc9d68b20ed63cc56841bbd.json` | `GET https://api.osv.dev/v1/vulns/GHSA-jmp9-x22r-554x` |
| `feeds/bodies/546724bd21096e519398162f847f1daa44b1163b4fcc6e0653b8203a2e93bcef.json` | `GET https://api.osv.dev/v1/vulns/GHSA-m6vm-37g8-gqvh` |
| `feeds/bodies/8f6bfddfb9b707ee62a372501f7ffc960b8fe5b7c96d6ea3400bd21de60b5b12.json` | `GET https://api.osv.dev/v1/vulns/GHSA-mgvc-8q2h-5pgc` |
| `feeds/bodies/803dfc3a5c5af98c9602cb72620dcca5cbd3632e911986b6adfbac969d2cba4f.json` | `GET https://api.osv.dev/v1/vulns/GHSA-mjmj-j48q-9wg2` |
| `feeds/bodies/4d9968833ba74dd960e9e45fe4adf126a54671902d649f04b7e60c53974252d8.json` | `GET https://api.osv.dev/v1/vulns/GHSA-mq64-j8f9-9gcj` |
| `feeds/bodies/9bb157a709f56725f608383cd1f3b890ae80b80218122f7c258c26bc49958d20.json` | `GET https://api.osv.dev/v1/vulns/GHSA-mqg3-r7h5-24x4` |
| `feeds/bodies/65bf5bab9c2a3770cb91034ac6c763d321721541a55c74eee7cd616a5f0ed58e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-p22x-g9px-3945` |
| `feeds/bodies/356ee3d66c9d120f8a39c34a4cd965d831d2b89073bc9e08f57443d80f199d1e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-p47f-322f-whfh` |
| `feeds/bodies/c1b53a999b9f31de4a8ea6b8558bf3cded5a031a84f76bef22cdfa5792382080.json` | `GET https://api.osv.dev/v1/vulns/GHSA-pc63-qcmh-9cmg` |
| `feeds/bodies/c50aa0e4ae203721e44d028e449730b77d1c4ac6ab6249bdc9200269bc25d065.json` | `GET https://api.osv.dev/v1/vulns/GHSA-pr98-23f8-jwxv` |
| `feeds/bodies/6daa5f037ada8885c562f373d3bc8ef588f4fa4b24436f8574cf477b323fec37.json` | `GET https://api.osv.dev/v1/vulns/GHSA-q3mw-pvr8-9ggc` |
| `feeds/bodies/615ae6dafd4c9ececb398eda14303ddbed6ea17ac6c628e16a4d37273cf48599.json` | `GET https://api.osv.dev/v1/vulns/GHSA-qppj-fm5r-hxr3` |
| `feeds/bodies/6640c2635fc058767217faeaf828a3657f913d8166daaf4dc2d150bcd3a6386b.json` | `GET https://api.osv.dev/v1/vulns/GHSA-qqpg-mvqg-649v` |
| `feeds/bodies/338d75e23b5eb139a6852251c2540285de319a3f68ec36591d8a13ff49d7cf13.json` | `GET https://api.osv.dev/v1/vulns/GHSA-qv9r-c865-cp47` |
| `feeds/bodies/1551d2fe62cc7590ffa8ddac64ed1df4d925cf9fa4009cbb878581cb189a15fd.json` | `GET https://api.osv.dev/v1/vulns/GHSA-r29c-68gh-xp6x` |
| `feeds/bodies/4c18410bc3990ea8dd4892687918b932990416a9aeb45421958d7d23c81859e1.json` | `GET https://api.osv.dev/v1/vulns/GHSA-r38f-c4h4-hqq2` |
| `feeds/bodies/0863e53fda45d6576984cbacce0b60be394177843fb2f5d3cb4c1281461d2698.json` | `GET https://api.osv.dev/v1/vulns/GHSA-r4v4-5mwr-2fwr` |
| `feeds/bodies/0bf65198dd225f4ce3cacfbecf6f1126d2f8b4c303356d2b95cffb2c6ba812aa.json` | `GET https://api.osv.dev/v1/vulns/GHSA-r5w3-xv2f-j59q` |
| `feeds/bodies/1204459fb664e297753f9d62a0cdb781afa22260c5b05f81c317520fc1b5fbdf.json` | `GET https://api.osv.dev/v1/vulns/GHSA-r6j3-px5g-cq3x` |
| `feeds/bodies/d50987dfbbbd87949fb658d48e8f4f0feee087bb38d94d081b4bc4cdbda0de26.json` | `GET https://api.osv.dev/v1/vulns/GHSA-r7wm-3cxj-wff9` |
| `feeds/bodies/d9ff07e6438b9582a681a88eedcd48704059f589f955e87d618f668c56dbac2e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-r936-gwx5-v52f` |
| `feeds/bodies/164c1fac07c5d8ce312095bbe01dbb5178a56cfdd27711bfac0732ebecaf449d.json` | `GET https://api.osv.dev/v1/vulns/GHSA-rc42-6c7j-7h5r` |
| `feeds/bodies/9bd3c6c314d4e47532e11b6ca8086de0265ac4804c423cbe6aab3753ff7bc492.json` | `GET https://api.osv.dev/v1/vulns/GHSA-rgv9-q543-rqg4` |
| `feeds/bodies/9d676d526a919db922ddc0564ff90aa47a01e40f58c838c555a99d2c588d4bd1.json` | `GET https://api.osv.dev/v1/vulns/GHSA-rmj7-2vxq-3g9f` |
| `feeds/bodies/50987e96b1f8584504660e1047228a7e9c1d3809c7624f6c44ec81a708e463a7.json` | `GET https://api.osv.dev/v1/vulns/GHSA-rq2w-37h9-vg94` |
| `feeds/bodies/8b70484a31e7751edd995093ae891f9bcecbc3fa4c20c0a952e6c6c9d0c9fc54.json` | `GET https://api.osv.dev/v1/vulns/GHSA-rv64-5gf8-9qq8` |
| `feeds/bodies/44144c328de038779a0e3c70dea8cf04c269efe09aecdba673f3fdc10be675fa.json` | `GET https://api.osv.dev/v1/vulns/GHSA-v682-8vv8-vpwr` |
| `feeds/bodies/75c495f8062543b3824e2d5cc20bef6fd9a021d3107a0632cd23fa621a39ce3a.json` | `GET https://api.osv.dev/v1/vulns/GHSA-v7wg-cpwc-24m4` |
| `feeds/bodies/13735c720fb626d42bfdba48d877f79e32a35e18c92662377fbe471cfac38231.json` | `GET https://api.osv.dev/v1/vulns/GHSA-vfww-5hm6-hx2j` |
| `feeds/bodies/46d1c211a98ebb95412aa4924807d0da8036d2ba0393aecf09a79677cd307294.json` | `GET https://api.osv.dev/v1/vulns/GHSA-vmq6-5m68-f53m` |
| `feeds/bodies/079135d9acf76ba60f5921fbe4e1996005b6c6e3fbe8e9971b014239ceca4fbc.json` | `GET https://api.osv.dev/v1/vulns/GHSA-vvgp-rfg2-7rr6` |
| `feeds/bodies/d128df89e3263dc51fbcd160e8b4b5cf2b28bbf80a0a461ef4854a14d2894884.json` | `GET https://api.osv.dev/v1/vulns/GHSA-w37g-rhq8-7m4j` |
| `feeds/bodies/291ff232c417a9ead57728e4a8173a5ddff61545eee042426a1073701163427e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-w3c8-7r8f-9jp8` |
| `feeds/bodies/6c3bd21cb5e04faa71e7de5127d83ea224af01cac4fd30bbf078590ff60e0c75.json` | `GET https://api.osv.dev/v1/vulns/GHSA-wc4r-xq3c-5cf3` |
| `feeds/bodies/ff329712e91468a78ba3ac9fba82a7466a019f77cee84cc5f02fbbe5320a629e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-wg35-8jpf-2xv3` |
| `feeds/bodies/675691970cca2ed4ddb1b0755affc55c78a7c8b637a61e1fd548d9ec706553b8.json` | `GET https://api.osv.dev/v1/vulns/GHSA-wjgm-6hv5-3cvf` |
| `feeds/bodies/efcc4136a7363da36608d23a0c6237d5f2e693d48f69f23e2af5c7d2f75ce3e4.json` | `GET https://api.osv.dev/v1/vulns/GHSA-wm9w-rjj3-j356` |
| `feeds/bodies/258a5c69d6c9cb01af28c57b2823541f912ae438d15e166e615c622dfa4aaa59.json` | `GET https://api.osv.dev/v1/vulns/GHSA-wmwf-9ccg-fff5` |
| `feeds/bodies/3daf55d948383ec325715555947453ba370d613bd2622547c06cc324dd509478.json` | `GET https://api.osv.dev/v1/vulns/GHSA-wr62-c79q-cv37` |
| `feeds/bodies/e867611b24fa3e0a15e36e065c28f95a1ac98d45d43b1262cd5cd9e6df6e5f86.json` | `GET https://api.osv.dev/v1/vulns/GHSA-wv8q-qhhj-9h54` |
| `feeds/bodies/730ddc4f529d9ae47444e6ee4db7e39b13caccea2a7c8aa0fd623dc5ac40b2e5.json` | `GET https://api.osv.dev/v1/vulns/GHSA-wwpq-f5c3-7hvx` |
| `feeds/bodies/8755cfb2766752278fbd9b50eb68a6f887ce2ad34162c804e447210c01265421.json` | `GET https://api.osv.dev/v1/vulns/GHSA-wxpp-56q6-5pcg` |
| `feeds/bodies/e89daf0536dbe04e9c4cd26afc858b0bee23f70f91c27957c8b2dad971e913e8.json` | `GET https://api.osv.dev/v1/vulns/GHSA-wxqc-pxw9-g2p8` |
| `feeds/bodies/f6f5a0551bf6ee7f3ac1a5e604f0d63bd805711db29a0899d9fc7f5050a695cb.json` | `GET https://api.osv.dev/v1/vulns/GHSA-x23c-287f-qqv5` |
| `feeds/bodies/d6b928ed77ee813c23595214ce499efd8069b918105100cef1d7bd19b1f7afff.json` | `GET https://api.osv.dev/v1/vulns/GHSA-x4m4-345f-5h5g` |
| `feeds/bodies/a361aeead189cf7633d82112e3cdae219290ed28e99a78472ea4c806ac1ca476.json` | `GET https://api.osv.dev/v1/vulns/GHSA-xf96-w227-r7c4` |
| `feeds/bodies/0a859eab8b25d87ed88e85a51f0103a1d14d2fa2bfdce174e68746cb881e1d0e.json` | `GET https://api.osv.dev/v1/vulns/GHSA-xjw8-8c5c-9r79` |

## The NVD's API

- Source: the National Vulnerability Database (NVD), its API at <https://services.nvd.nist.gov>. For each CVE that
  OSV's answers name: its record (`/rest/json/cves/2.0?cveId=<CVE>`) and its change history
  (`/rest/json/cvehistory/2.0?cveId=<CVE>`).
- Recorded on 2026-12-05, without an API key: 284 files, 2,111,782 bytes, for 142 CVEs. They are as the NVD's
  API served them, unmodified.
- Terms: <https://nvd.nist.gov/developers/terms-of-use>. The NVD's notice, in its own words:

  > "This product uses the NVD API but is not endorsed or certified by the NVD."

### CVE records

The NVD's records hold CVE records, under the CVE Terms of Use (<https://www.cve.org/Legal/TermsOfUse>):

> "CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy."

> "ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN PROVIDED BY MITRE ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS, AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE."

MITRE's copyright designation:

> "Copyright © 1999-2026, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation."

### The NVD's answers

| File | Request |
| --- | --- |
| `feeds/bodies/d5a131688a84a5b3ec29d768cbd8d537961dee8e77ab629328471dd9109505d5.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2016-1000027` |
| `feeds/bodies/99ad1a5651cfc5dfe13fa8e36d74aa911bf211ba19bf3a46cd5459feee063ed6.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2020-36518` |
| `feeds/bodies/bb83fbc33929efed295e88dcbc63740d59fcb9a581fa50dd4d977cf571c0589f.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2021-23463` |
| `feeds/bodies/f07219442ee118dd7dbdb486ffb6181e47909f248fa44a8db47e9439961bf77e.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2021-42392` |
| `feeds/bodies/8050b617db6ccfeeea989d660acb9f592872404c310ce1370a4cd59384255b0d.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-1471` |
| `feeds/bodies/406e303fb5d3d65c02ed384b8f65f6cab65920263981cf7f389485a7e0f110c3.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-21724` |
| `feeds/bodies/6e87f5a4f8f754b6beff49dc8f5564b34e5dfc7ad939b95cebb47924c918e31f.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-22950` |
| `feeds/bodies/4ef48deb31047a8a028a4dc8dfbbae5405d257d1b4f529a0ebe4a7acad6bdf1c.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-22965` |
| `feeds/bodies/45ac0cb7f2009fbf8a7c1d5d932030ee23f22687422a2f8e6ab31d0d00af5f63.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-22968` |
| `feeds/bodies/b2019c59dbaaea91e740d2c1e0911859ff5b7d43e7a807d585a517baf5987ff4.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-22970` |
| `feeds/bodies/4303d85663b5cc0525bd9ebc64662943b7d7090914ec8a00124a61271379ec31.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-23221` |
| `feeds/bodies/4fadfdeabb3e630e5a17ff809b06b7c93fb4cc5a333244e63886ebfe44451629.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-25857` |
| `feeds/bodies/5718df3a11dc6d2a987b201212c4f7d893822a5be790b469c6d6358684ec329e.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-26520` |
| `feeds/bodies/d075dfe0d15238e3c55bdcf2ebdb0c710c44e8544b426502d45e9c036b607092.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-31197` |
| `feeds/bodies/17762b5ef727f713d86dd2f0269fe8fb70d208ac59f4b0573130ef4ccd493248.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-38749` |
| `feeds/bodies/16b19b2577cf085bfadf0af8d5d0324d63a85154b9b332afebfb13d14cef2c7d.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-38750` |
| `feeds/bodies/eeeb9d55a6b412d5921a5f1d9bb903d5e10de00fbd770e17099f0d56f9c0fea2.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-38751` |
| `feeds/bodies/11b688e01f6a11da72353b24b04cb66ce32c4364b47fb93b1fa8eb06bf6cf4e9.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-38752` |
| `feeds/bodies/6755a07d0d9470a4ce22c040f6b3b0faf8b964ea26d532ae4a94f43df2ff388d.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-41854` |
| `feeds/bodies/6808ffbe336dec7486ac1c09f0464bc03f42de63bed83535e0a32d9375d7b703.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-41946` |
| `feeds/bodies/9d7fdf2d2943f84355126cff2f8e13420db0475be6315ffd9370033936e4eef5.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-42003` |
| `feeds/bodies/a0843170268a25172c15b09c749e2aa228cdd5df131c38966793357304ad346a.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-42004` |
| `feeds/bodies/5dca180b32ea5a920f9e83e5183a184460e39154298918b77ab8d0b0ab9240bd.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-42252` |
| `feeds/bodies/8fdf7281a1607bb0849d0cf15cff5fbebbbdd6b9d0de102bb6b40eb42db2e99e.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-45143` |
| `feeds/bodies/686934003a3bca4e0bb4becc46eac754f0d9436476f2d9691fbaa823d6aba401.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2022-45868` |
| `feeds/bodies/24a317c616586ea3432fa6e0e143d5c8ec19ef5428a186a533763fb0b9c310e3.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-20860` |
| `feeds/bodies/04bbc0e39bd4ebf0ea91e84e6ed79ab6c4ffa562ab62b6978d046b7a3604bf78.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-20861` |
| `feeds/bodies/dcb9db2fadcc063d1a736b90ee353e3e36598c44ac2b1326341832e13b136537.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-20863` |
| `feeds/bodies/ba9f08df50e1478e3423731d30cf3abc18e8dfb19c05e85760003b999b5c7651.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-20873` |
| `feeds/bodies/3aa4e3b50adbcd158167d9ad843cd4404749a26db74276d8857dbf8846fd7314.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-20883` |
| `feeds/bodies/35926f0557ccd08c30a5e4486baf86354b052d660cb8f555f6088a0c57628d4e.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-22102` |
| `feeds/bodies/7ba1d58be610137e7cfe4cd140f90758c0b96aa22beaf7deb3623c97e4b0c93b.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-24998` |
| `feeds/bodies/34684815b0f497017e45c6b5b1d321c0e3e9fda7a0c5c70426dc33ecf9989ca5.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-34055` |
| `feeds/bodies/145c1cf4ecc6724b7ad300a4d0f076c20aa54927e6e881631d1fad5ba632f715.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-41080` |
| `feeds/bodies/1418c48bcd4924506350c86daf06e60862fb6f9d107328b4ea5d57845e447d23.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-42795` |
| `feeds/bodies/092229279055ef5338cde8c8e9add84e401b94e99e429072cdb60f3f15ff0572.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-44487` |
| `feeds/bodies/7104b9de928caa9e2571cd8adbc0ae3e4ce39c97e4f4550bbcd7d0fa5eb696fc.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-45648` |
| `feeds/bodies/9ca8fa3d50fb03742d14117555d8693137befd215137b5c8ac7a6990bd00f9b5.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-46589` |
| `feeds/bodies/03038455acd1bf0a7966d6da2b04da8940b5813639246ee48f88531b98527bca.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2023-6378` |
| `feeds/bodies/f8e5372ceb4c30ab7d894f3b1410b9d86c794836bb852ca71a3967178ed3485e.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-12798` |
| `feeds/bodies/fc33ccda1cb4acde3f66089f40e7cccd2bc14de9c976497997ec7cef612aa6bc.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-12801` |
| `feeds/bodies/5e906c29fde808a448fa711c0af45a2810b1ee6f5997a9c1372f1d439876d207.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-1597` |
| `feeds/bodies/deddc8bac44721ff9f37878cd3ad86021a246d480138506da0da8fe2f4202368.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-22243` |
| `feeds/bodies/a2e37bc0913a34ffe484ce6f315c106848be3b7766cd10da5d15f2ecd290a4a3.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-22259` |
| `feeds/bodies/b20473dd283107620f09e1181c9a62572e5e24a6b0642a611eb4db6584ada7aa.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-22262` |
| `feeds/bodies/1d12ef5c82e3259da36f44937e422fc8ca886d0fa48d6fd2c83edd51b3bdda06.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-23672` |
| `feeds/bodies/ccba89f709a00fcf816363b6e4a93aa8b98270d7a73c28cde2860c0b430cbea5.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-24549` |
| `feeds/bodies/846fa24b69a4a30482bf06aa547d20e117e00981fc2920b28bab4b13325ce437.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-34750` |
| `feeds/bodies/110e1a4e0d8a1bd2d01f52d11eec0f4ebf9301c69da6352e28906a316a0835dc.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-38286` |
| `feeds/bodies/6ef50f1b1df41a69de5fbb489126ed8a304d21f6623bf82455ace60c70e7e4dd.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-38808` |
| `feeds/bodies/c0550e87367767f1f23fa4ccc875aae72f47ec9497e038c8f508bb101b49c28a.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-38809` |
| `feeds/bodies/ec6967d22dc0bbd9cfa65655000f40e96cc2f6b7776cf0c8fadb4eaf47e488a6.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-38816` |
| `feeds/bodies/ca87633f2c3e64005f21d9976add79fa98a4b156b4e0f0f83f77ef465d55de1a.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-38819` |
| `feeds/bodies/0e6579192af7d5cb4d270b16e93c8e62da41550cfa697c5def01848e5d55e9b5.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-38820` |
| `feeds/bodies/9370a120687311bb167ba6d3261a47910575c1db1d5dc5e07ef7d5b4f9d15bd6.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-38828` |
| `feeds/bodies/f7869c70bfc4fe6b59fc200fd1e6fd887ae228e1c6a9e2d652a8da645e93c874.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-50379` |
| `feeds/bodies/ad68b619868445cdaa881eb1644b326ffdeb0993146910e797cbdc9c7726c1d5.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2024-56337` |
| `feeds/bodies/8cf705eb4ab11c950509c40062d971ba67d0a1edd1d6e6d193792aef70eac6db.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-11226` |
| `feeds/bodies/6106b85ec59f770b063412555f5d38a0f9a6a81ba82cb435560f7e8856b21649.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-22233` |
| `feeds/bodies/b546c553953a11aee9a92c3921301cc00a3ffbfe9b68ff49e449bf3fe0400633.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-22235` |
| `feeds/bodies/94e29ff759be92c1da790e3756c3689a61c3d9d20ed742d29c6eb2830e1c3a9c.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-24813` |
| `feeds/bodies/d7c46d76a02dfca6d8b50fe75ee026feaadaf75f2bd72bede5383ffa7f762049.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-41242` |
| `feeds/bodies/9e71323a1b8482c1e81a90b6e9fe78cb1acdebccfa7183c2771721e0320d1787.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-41249` |
| `feeds/bodies/c4bbb8f7c5b6b1dc25c7a3b8b2218770d9a22104501d8ac384ee8f6c30746306.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-46701` |
| `feeds/bodies/89aa278ea7dd52184e3b5ab5311329a31de9276e1e3cfadd89766437488cbd7e.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-48988` |
| `feeds/bodies/d71202ed793dfcb7c70ad7445d3002cf4f0f3f2b9ef93ae87497a4e36d12e667.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-48989` |
| `feeds/bodies/5b8692b9a8644dbc2f1719ba65125a117f6d84df1adfa612855649be4a9bab01.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-49124` |
| `feeds/bodies/8212ffae60a5d56983f2e689db8c5827730698d2ebeb51e13ce2e2bf9ae3dc48.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-49125` |
| `feeds/bodies/ee253fab55e48e6c0ecb2c5431a323a18a033307d242def2db0b69c51010002b.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-52434` |
| `feeds/bodies/67bc36052191180b019f6e43f8f8977c07cc9f1dd21a68e2cf6ccd3e5331d1da.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-52520` |
| `feeds/bodies/c6cb098197be386f9c991b3bee71458a581dbe17d88aae4deb7da6ea785d59d0.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-52999` |
| `feeds/bodies/ff05428880ff5e8b7d70e97c3ea8985e8baab2670a07124a68aef5abd973a30a.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-53506` |
| `feeds/bodies/c47c82cd2682805ddc080bbf6bf0780f816a52ec6b5c5860d0d1330e5e7845c2.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-55668` |
| `feeds/bodies/16efd981f3ac4a3f899231325b10a4db39a9d6383be8ff9e1b0fd03712366fcf.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-55752` |
| `feeds/bodies/002edc56f68bf5ae3b46fb9928665ba3c8d9c7d5bb8125e04e0bf6431694830d.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-55754` |
| `feeds/bodies/1102319ba1f6890dfbf4173041c3182d3afb124fe4e89814a5ed46c37f34bcde.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-61795` |
| `feeds/bodies/539201457c23c5fd2d83ab02168f9ceeb0a8bc6715f3f4189eb2af0781df3b54.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2025-66614` |
| `feeds/bodies/8a864552888574a8911460219bf17f4ab5bd26911b793f211aa6c1351879d23e.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-10532` |
| `feeds/bodies/665c88c6926b194255638aabecea07a38232f3a054a3990bf32f684aef840316.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-1225` |
| `feeds/bodies/0523479e678b6bd275288157118343102bb4b7641454591232ccefdcc0e89adf.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-19032` |
| `feeds/bodies/bd319907b252ab1d6644de2ab92e8a71fe9f61156c9e32461fbe13ff96bb2990.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-22733` |
| `feeds/bodies/2d558f1d604444c9aac00ae4d50b24c06bf1dbb70f759cd499a13dd014e36cb6.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-22735` |
| `feeds/bodies/e183c3c58d6338cb19fa6dd13874ef690a6b87f46d5c0bf965f6f0b77465eb5b.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-22737` |
| `feeds/bodies/adc3f8bf33a07b4bb816025918f0c055ff483ab86e9ce7b0cabb52982aad05a1.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-22741` |
| `feeds/bodies/e62d48f25eed938b34877e48481ff6a6fe96fa9081aa4499b9be55a8560bfac6.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-22745` |
| `feeds/bodies/fb27921e977142ba94a279cfa2f056d23254f9b8d2d6640931bd863ebca953d7.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-24880` |
| `feeds/bodies/f51b4277a176eb4a861cf7f3501888a5b7b5c395bccb5085904003df8cd60d4c.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-25854` |
| `feeds/bodies/0eff71bfad858f49a9a61a513aaf14de416fb45fd46beed6cf50b6d8c4b26988.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-34483` |
| `feeds/bodies/16da2742b6f2df24611f76ef3a379fb1e26b5b56ec82b418c169b7aef07ca4c4.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-34487` |
| `feeds/bodies/777d1ce184aa80ae79650844a9eb223c476bfb8c8f618e46e413c2cb2fe1b1a0.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-40477` |
| `feeds/bodies/a9405a7714356036cae9eadfd8778a35a2cfd5ee266f4bf547426c1909bf6392.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-40478` |
| `feeds/bodies/cb9cbd8d74114ff7fa9963e9dbc1a246d6778ec569df7935f3ba8894ebdd47c3.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-40972` |
| `feeds/bodies/245cb7ca922bad2a182131248ec483b67a7117cc537589d2f6b76d5f73d401de.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-40973` |
| `feeds/bodies/5401c722a2d478e9b3649cb10ca377a7aaf442b767f62ecb7733adb926e353f4.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-40984` |
| `feeds/bodies/3477a2a609d674cfca5aa3909095072ebcba35185b4d17802ebbd6d4dc219c8c.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41001` |
| `feeds/bodies/51608a076abe62a0a0edb542676dc604ed0bba2ff2ad7c254edb64062d73718a.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41284` |
| `feeds/bodies/af2ecc6efe16a4b4961450056a24887c9a4229499821f3f3ef76505ca243e0e7.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41293` |
| `feeds/bodies/6b9c9f3134f61c6cac29e26dd84c104d44b039378001b15e3eb1f9ae41e62aa5.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41711` |
| `feeds/bodies/baa4913b3fb93089a740a4fc9c82f43e91e6f9c039f26755d56912bce4d19e0a.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41716` |
| `feeds/bodies/97e75e37b82f3a4c2f71bade3fd98221fb520c4d87b3eec29088feca000abe21.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41721` |
| `feeds/bodies/dfc854659d30830773e9cc2b7f2e76650e26b0bbf2448ea5ff0a3245b8d21119.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41841` |
| `feeds/bodies/c86a3211254845ad7cd042d7c666b35d76ca250a7fe9d4bfdd0a0a2407d84b22.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41842` |
| `feeds/bodies/f2fa576e7f6a829df342527eb4a24c57695f94c01b5b6f2531270fb11dbe82f0.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41843` |
| `feeds/bodies/94e9610525d3134c57892afe89bcf55589fede4e4e1f132f4044ba45650d3132.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41844` |
| `feeds/bodies/37fabb27f0a1a5516aa3f2856fe354073d99a2ec3d0639ec38625ea1111acd3e.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41845` |
| `feeds/bodies/2384749778b2ac5ac116841c11296a256e0285a9959d31f01ac12110167836c9.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41846` |
| `feeds/bodies/5a349f70fc0c969dc6c077efc5c5882089ad2a9ba0083d7206e041493cc7de77.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41848` |
| `feeds/bodies/e8840dc713d9532a47f4191d191b5141f7760cf3a2cccb5fce8be7869c0b86fa.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41849` |
| `feeds/bodies/528432838bdcb7bb22bc98a0943b367aeca7a4a5b0d14a86f91756623b17fe18.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41850` |
| `feeds/bodies/f9907faf424c51a18c83d768892d1c20315c11750e83f2c1649332857b0907f3.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41851` |
| `feeds/bodies/09bef0e12e44de54a3f2317cfd2b6bdbc124e49c3553c8f2b3555e077b8b868a.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41852` |
| `feeds/bodies/c109ea1532c8eb57bc6c9e748b1d1d40821ac3ff1ed5c610a148659781d394fe.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41853` |
| `feeds/bodies/0e318432654c60c80bbb29284b978cf67577d9335683cb04c00ebe0800b23c2c.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-41901` |
| `feeds/bodies/99008ccd561c60f1fd8929ef3a5fa764c30f668f18872c70d5a6df2d21e2d23f.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-42198` |
| `feeds/bodies/0e0f77e7f59960336ba5ab9fb1c2abad23c9188165895533ba07fc1116affd16.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-42498` |
| `feeds/bodies/9eded391c03225026cbe207dbabfb592e81dc49f807be1694770af168448892c.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-43512` |
| `feeds/bodies/0b28fca8b03208750176bdd6b21b1ba57ec2f62d1427d87a725cd8c84aaf17d2.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-43513` |
| `feeds/bodies/4d49850aa8473ecfbd15a4cb97f55ca20f78cb03ac9da0ee115b74cd69693cf6.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-43514` |
| `feeds/bodies/612a60d244931e12292783e70d991887a784d7d3d4874bf9331a50dbbdc974aa.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-43515` |
| `feeds/bodies/9c27c9cbd5bcab9ed5d137a1cdd76ce2687809c9c392e1fbb6ebb8b6483066df.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-47884` |
| `feeds/bodies/c4289ea5733c12f59095a13e641872af990161dd723f226f81491177ce245974.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-49844` |
| `feeds/bodies/81b2b6fb18509a8a14e6a478ac1ea45e81059dadc9cdf0920073c58e1279d7c9.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-50193` |
| `feeds/bodies/898d881aff24be3376cfc6678eb58a5dda14a314fb7a5347f28ca11deed9b94e.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-53404` |
| `feeds/bodies/29c2b3743313b16ebd1ffabb776abe1fe3ad57beb1d90795b9c2b41b27b4ead2.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-54512` |
| `feeds/bodies/585f5ac7109795935089a56c493f4753de88767492660f5d7401fb9a6ef446c1.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-54513` |
| `feeds/bodies/83818e26cd5332d196aeae7efe6f292ab87b0d8e0c85d65ec5fda398c6f9cff2.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-54514` |
| `feeds/bodies/9e506e0f4f3ec3596a0bf75939427711ee5744c944c8f7132e7623b27a7aa1a7.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-54515` |
| `feeds/bodies/1e8a7b8f354d41a0891a8314e04cb0a1863b956c3968a64902387997c48420ad.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-55276` |
| `feeds/bodies/f85df96e99efbcaff84f8b7167453eb7dd7b4f14de7153e7e45692a5467cb07d.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-55956` |
| `feeds/bodies/0999175c382f32fab2770433065ef8546b6c0762aaa9659e07de327c6cead0f3.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-55957` |
| `feeds/bodies/122d17c057c3d7aee3a8b939b04e0cba5012954d163fa92db012c5dde194bc28.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-59281` |
| `feeds/bodies/4fce61cbf4c8a7ba168b81e1bcfeddc0829a649ea3d6cef168a1ab3fc4ebd6b9.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-59889` |
| `feeds/bodies/0f7c3ba173b382fabe43a32dd0c59225d82164b983cbde012653150b95987eb9.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-65182` |
| `feeds/bodies/521f243bcffb23a7650c3cf1c630957ba5785c5f693e99e4816bc7b7d0064ac8.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-65905` |
| `feeds/bodies/0ad9eed8f42f61f2b6e790003bb546fc111432b589a8960684eeae7856cb9076.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-68494` |
| `feeds/bodies/e364aa5ab6c2708734bfd9d1cb429b71bbdcf6a08e36f616e426691287957030.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-68525` |
| `feeds/bodies/2f95f0bcf1e4b215bd7d33a6447f259308dc6c5238485fe8ca1e5ed645ecff5f.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-77310` |
| `feeds/bodies/2adfce7235bc6e5a8f08138858bcfbf4c4a5fb18b2ad36fabd20362600a01c07.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-83557` |
| `feeds/bodies/15ed6efa40a46d1023d47a006283c4259a59c5b8eec6e18d7544d7f94e1a8ae3.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-89425` |
| `feeds/bodies/7a392595c7da9dda52504e301f816de012e277917759f650afedbdedb3ecbf72.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-91776` |
| `feeds/bodies/f7a90188d45cc19682527bcdd88b73123b2083ada578aef41dc895a1705961d0.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-91777` |
| `feeds/bodies/7d83ebaa109d8307f609ba5a4651cfc4701c05ca3549807c885625bba7ce946a.json` | `GET https://services.nvd.nist.gov/rest/json/cvehistory/2.0?cveId=CVE-2026-9828` |
| `feeds/bodies/b08b36062319435a4d9052695ce14cccf595a2f3667646efe33f1686105a9eb2.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2016-1000027` |
| `feeds/bodies/7f04af13140b8a0526a9d2f29c3842d0c9c7b32751ce911b486aafa7a76f6abe.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-36518` |
| `feeds/bodies/989feb94df7f39c9465007def7847a80f675d746b79f0808e0b121c1211c6468.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-23463` |
| `feeds/bodies/e188a6ae2ef5f9524f2a11a744cbaadb24021eb49ec068f0cb0c29585fc03de3.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-42392` |
| `feeds/bodies/2dfa32aaee749ccc264034ba37c9e13b932d11e7f84f30265e313f8e4882f85d.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-1471` |
| `feeds/bodies/4007b4afc3f618854d6e389316ea2460603fe58e473896277d6a806b918ec705.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-21724` |
| `feeds/bodies/d6d571c6cfd4042a2b98c0f4b584eb77b0dd50d91bf39c4aa52057fbebac40af.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-22950` |
| `feeds/bodies/f64e38ea2df6b84c6a8e0e230f7643ce7c3758b988f4a546e89600ab35d28720.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-22965` |
| `feeds/bodies/3ffe00f46bd5e99d6dfbcc2fb2ce3fc7d2a61dcf2962856e7723576f46c94bf3.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-22968` |
| `feeds/bodies/8b8b36bca682a841f445f04194e9528a3a4373a1cd83453a2f0dfacf24e63c15.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-22970` |
| `feeds/bodies/e9ba2edb4526f9c85f30630ad85897f3e26c56ce85be404954a4ec46689abe2f.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-23221` |
| `feeds/bodies/a882cd0721d7b6b70e5e71d398bdfbf8e54b5c1c9239beffbc3f95f9035f0f21.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-25857` |
| `feeds/bodies/1ef1a8d106ba05cd8f9750bb50af02e27842655e89fc85beb91a16d355abf16e.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-26520` |
| `feeds/bodies/7c3b270aee82f05c5709177e94bbf9da09e44edf89b7e279f4572bc247a61d96.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-31197` |
| `feeds/bodies/273ac4295a7da9321115abb0372d2b23d68ae2600b814682ec38b4098d36d590.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-38749` |
| `feeds/bodies/1320a21a6c7db7df8a689c33269b6ee90aa1eb2b207a21eaedd1c243ce8205c8.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-38750` |
| `feeds/bodies/491127f890f7b6572a364ae2b8ebd8944da7d9f99d7bec824ee70500aa4e8da9.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-38751` |
| `feeds/bodies/93388c8bc39a6d9b0d0f401a2259545605e598f500729e69db1ac22481de922e.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-38752` |
| `feeds/bodies/73e7e9ac0565595d295530af89de4752bb6bb0943bc15125949e5ed3d98c7ea2.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-41854` |
| `feeds/bodies/d20588bbe993890d279aa686d2797177349ac124fd53cbc4cc552db37670f448.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-41946` |
| `feeds/bodies/921b6a30a32e25cb47eaf54dc9cdf88fad52fc457d40c869315d7736eb178f10.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-42003` |
| `feeds/bodies/7a22878e6a35b6cb1ed84b34049d747005602812c1281991c3e9517af478da32.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-42004` |
| `feeds/bodies/dabf3be2112f4610ffda5975dc3dcbf03a3230c8d2c9500fd0901eec8f6e1657.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-42252` |
| `feeds/bodies/0f25556cd2693db7d32cf9d8c6b4d34b66373111050e3965b634ca9a59d16495.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-45143` |
| `feeds/bodies/7343703bd9038c2cbc3e1a5542aee26bca14ec0b2a077b9d0bf8b254e202f733.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2022-45868` |
| `feeds/bodies/98fdd24b3a872cd1ae5a44170373b23cef278ef4830328c14d05d90efcd8f9ad.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-20860` |
| `feeds/bodies/6611e400da2b91d33a9921d67327788ec96c9794e688e0e0ecac4dfa36b518b7.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-20861` |
| `feeds/bodies/be52c871b6c5bfbd610ae8ab313d33cfba01730a5205cea6360f07a5f7afad4e.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-20863` |
| `feeds/bodies/d2cf5a37776236cc7859c7ffa4f4e7f1499de841943151fe4cdaa6da8a759182.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-20873` |
| `feeds/bodies/d5bdd49ea152739d1e269bbbbbb6e4fb42c58ce5e3dbf33b5cc0dfdc50143685.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-20883` |
| `feeds/bodies/54db96175e779498c61beb4d0132a2ac8492df41e66db8c921354382abbda277.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-22102` |
| `feeds/bodies/5a5ffe3fcc68f46a3152fe31b10e86cee8470967eedbf320f061dcee37614a79.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-24998` |
| `feeds/bodies/a1a1587b50de6fbfcedbfe0e92998d8d10f56800a01feae43bc2003f4d4ba2e4.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-34055` |
| `feeds/bodies/9373b3838938784bd8b998c951bf65879dbd78776233b6c730fdd6c7a439a821.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-41080` |
| `feeds/bodies/113bf6117d12c7fc28669025e67ffbb35b51317cebfc1d02d0790ed9a5dbbfe1.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-42795` |
| `feeds/bodies/5181bb9635c1203f0827f484116376f6d606cf0f23e22a9fff7e4b216650ee2b.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-44487` |
| `feeds/bodies/81634169c24f157ea709be463b0cbf09ed4c84bcf485b949eeeefe535ea2bf86.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-45648` |
| `feeds/bodies/9261488b97a266a484b1a5ba660e011eb552d14cc81382a7b5bb32acca4a725b.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-46589` |
| `feeds/bodies/bc07566def7c64ed34ae728ec6c29c09227a969891a3151fe78610099fc393ec.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-6378` |
| `feeds/bodies/2c261e8be0933d4314c007ddce70abc614c9314b7cb56cdab1c9a2e7c9de5cc5.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-12798` |
| `feeds/bodies/fdb89f14ca9e040a74565c644341313c2aef24c7fb2565bb0ce07074845e8b94.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-12801` |
| `feeds/bodies/4d4308921f105e87c6b99f17c330a797d6bd13ccc467beef4d5ccc21c134d78d.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-1597` |
| `feeds/bodies/238026d1d7aca4aa55b768d6d24f1177c73f07efa4462b0947561d5690b3a5eb.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-22243` |
| `feeds/bodies/3141001d9bf38c534c13a7e04ab975c19eb1656114ac9d4aceddf41e9f373180.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-22259` |
| `feeds/bodies/0992c19e5456e9573e11e1f706d59410cde7cf7e208d203b77ca0252b60cba86.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-22262` |
| `feeds/bodies/3dcc97d7ab32bbdb42b440d03bcb727a5697870f94489d76b31ca7309cff60e2.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-23672` |
| `feeds/bodies/6bcd74602c9fbc959bf83145165509a90e31634e00525cc17d3e3ed3659d602c.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-24549` |
| `feeds/bodies/49ef4018b780abb0d6c853b7e6bdea304a8c0bad6387a5d714ec4a174f4eecee.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-34750` |
| `feeds/bodies/e242511ca8975c4c04aa497b7161ac627edf0f28af2eb1e33fe550cb4c66afa8.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-38286` |
| `feeds/bodies/cedd5c106d756a1277c51a34b67dccec1be271127b55cd5b8239f3fde40d4a76.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-38808` |
| `feeds/bodies/f18344cfc4d07731ce2402d22f67107ba23ba76a6e05d400d4bad5d41384552a.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-38809` |
| `feeds/bodies/b6bed708adee1908439dbb5584e01d053e416198522c28691eec63b9bf25a1fb.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-38816` |
| `feeds/bodies/deedddb49c007a8fc1a6bc3857f0bfc5cbcb1be87291b3f8c7fb9c6a35722353.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-38819` |
| `feeds/bodies/4e34a9fdd28b240bc78920e876f800b213567f70902184d4467f3d5c9fcb4a88.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-38820` |
| `feeds/bodies/8981f933440b4f44afac1f4224c4ea5f1ee583b3511dc714478b069a84df6948.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-38828` |
| `feeds/bodies/562c318fb5e4b463bf85879c97f88efbb74aec83e1c1930c91505dfc5b9d7278.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-50379` |
| `feeds/bodies/d4e540a9922f2fff3102e0a9da7fb04d6bef3ea924de2a6e0fedc5688bba17e9.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-56337` |
| `feeds/bodies/35ef59dd67c82bbbd1f4f2127075062a576909cd8283ef2022987647b94272d2.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-11226` |
| `feeds/bodies/1d9c2593a240c927d1063509c0a69a9454fbfc45aafc31cb3e683210f2c6471f.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-22233` |
| `feeds/bodies/9643f8cecccb2b00a60ab24000fb90121615570ce18229a582d5744f13e741f5.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-22235` |
| `feeds/bodies/18619a705ea98ca2188fdaf1c4c490ba2a56c4c684cdea6dbdc04019ae14bc3a.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-24813` |
| `feeds/bodies/27204ec1c7aa1625b8733d7ddb8472c6654b5be24a613209c88914525edadbf7.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-41242` |
| `feeds/bodies/f2f93bf4a041d688662af45c8097f6a9bb9c63f8ce67d87f744a2245d0541c96.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-41249` |
| `feeds/bodies/80b3918c13a4e4b3dd281103de92249aea16728e93d525e28393f37836c51944.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-46701` |
| `feeds/bodies/a67ea3b67ddf5bfb1adec130b968af11c96803da595e44f9a45690f40c699044.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-48988` |
| `feeds/bodies/656a98e96ab60d3e92674cab76c10a19ea33d2bfbaa8080801804963dd595186.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-48989` |
| `feeds/bodies/d35c55fdd5767a58836033f221301816cd817012c00683ae586e67f45321db0b.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-49124` |
| `feeds/bodies/424e277308ed319b413add62f7c84270806383510cb612f86a3e51f49ffb90f9.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-49125` |
| `feeds/bodies/812f1dbd0462980e593a3e823b471d007eb7d0d9956c2e462a57ff24808a385c.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-52434` |
| `feeds/bodies/5e76f0106252a702320e9e5b6f51ddceacded377b2023c6c29a4de3edd3a53c8.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-52520` |
| `feeds/bodies/be250b16d02a43b5b34c39cef790af24a69569fa3607e92d382b73e8ec0b1a20.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-52999` |
| `feeds/bodies/4b5d3a277b3026a2e45fcc6524b88d886cbb7ff9c79f5042245af226020fc5e9.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-53506` |
| `feeds/bodies/f23fcec8afeb292bea88f7da87ab9a37be7405ae2b918a1e5547d7030a5ceff5.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-55668` |
| `feeds/bodies/2145b41a7a8871ce9a2a1d4df53403a6956732584d758fff687506d917910fbe.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-55752` |
| `feeds/bodies/08c43a66a7a6c309ca2398f5ffb95fa84a3f216e7ee8c39baf51f8a24cec9220.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-55754` |
| `feeds/bodies/adccc1cfa4fc4ddb56240b2279ab34c658c109397ae4394d6804d81cd3143d45.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-61795` |
| `feeds/bodies/5dbd2a3acfc86efbffe894c63d26ec7d3ea8de13cd0d4ebb71573717363082b7.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-66614` |
| `feeds/bodies/7ffede05d4c0923f7e413681ac3303916f60760c52995677922e468e8fb46741.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-10532` |
| `feeds/bodies/05414f25c5db6e0b7abd959c62da7924cec02f8f1ca55cb75109db3da6945ab1.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-1225` |
| `feeds/bodies/ebb1ed542aa38787b42305140c963fac34d3513957a90d0680a3422fe234e22e.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-19032` |
| `feeds/bodies/e8448ac1c3f7df6574fea1cc0e6e44e11e133ef2192db8ae2e85d8c4cca49a15.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-22733` |
| `feeds/bodies/9da94212e8b8b16a1221e6584291cc4e3db645937a751bb7761905bec71eb215.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-22735` |
| `feeds/bodies/4981463faa97356463389aada44c30e4c832fca5dd575d693c9da7bf3785fa21.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-22737` |
| `feeds/bodies/1869255dd863930fea4636bbeb6ba996bd89105d06245b834d82c79284348400.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-22741` |
| `feeds/bodies/795735ab9949a196cf73ad9fcdccb4465289c31ced2b8f2f17fc09201f32767d.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-22745` |
| `feeds/bodies/e55ffed86c7aabf018ed86849a6dbcbce399b07dba30b45437fa2106d6668e44.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-24880` |
| `feeds/bodies/214a003e6a51e03157e34f8b355f5760adf65124c4a4141c7a105edd7d44b9dd.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-25854` |
| `feeds/bodies/b9e56d8e4c0ab42beace0822449c32aade1588ee86fd4ae056f914e5c2c53e12.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-34483` |
| `feeds/bodies/b24aae31af088a405a385d2e1f7002b21fb933b3fce09630e874a57d10f46343.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-34487` |
| `feeds/bodies/f1645c1940efba00f5560d2134168e42307dc99e6f9b3c2ab3ee319ca74673fc.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-40477` |
| `feeds/bodies/241b0faf15acbc42558c8388272d7f39e8a95f6e867d4abd16ffd0f2e293251d.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-40478` |
| `feeds/bodies/35a99ec6bba3b9440c415cec0dbd8bacb11be4486c86951f819364dde2cb1a73.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-40972` |
| `feeds/bodies/e2040c5fec375d9bccdb2e4a10ed299eda3f02e00614ec26a45fd61e5f3f17ac.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-40973` |
| `feeds/bodies/e3c0bbb9277fa9c8605b9b69d6f5dc1abaff6bf7784bceed0b451697658d51a4.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-40984` |
| `feeds/bodies/2b930d7ac94ad6845de35dba8a07282107ec4060fe59cb399d73011dc331253c.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41001` |
| `feeds/bodies/26ad078cb36274d65d3b094a2e42bd0a1712348dab7198cd4db8e39a9cdf98a4.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41284` |
| `feeds/bodies/d7883bb980998da46456346b59557243a1c48402f0112507b649107a37915418.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41293` |
| `feeds/bodies/9b3345d02cf19534198a39a47c88e555785326a0b7669b6855d350c67c6a208f.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41711` |
| `feeds/bodies/21d3d2f3be2c64fc4868917bea9bd932f171612c9e00baa0c2ace13f0d8e49b5.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41716` |
| `feeds/bodies/6c81b6f96cb7edd925a4b818d46b6502fdf7dc66dabe4c199023b20d3b2b1fa6.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41721` |
| `feeds/bodies/73bdec5374f8b57dd6e7c761146e1743faff2b132378ab576bef23a7fad4328a.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41841` |
| `feeds/bodies/280a86ed28a271392f2ccf985546dc0db6564cce53a1a4a363575915f22155c0.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41842` |
| `feeds/bodies/bb5a6e11e5c632c99d23fe466bee400c103a7af7efed6d7c2ccac4d23236dd97.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41843` |
| `feeds/bodies/442f41fcd1550781e54fe84036fb8d8eeeeecb3e6efabae0fffbb141f48a3744.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41844` |
| `feeds/bodies/faaa0ef961fb7b14c1fea5f682b77d8fde2e70e88557ad378f415133d2cf939a.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41845` |
| `feeds/bodies/abdd457f83ef36422212883eba65b45b78e212d572d73670a9b26763bfa429de.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41846` |
| `feeds/bodies/ef34345062bda633b959433cca693eb69be1951f29c056ff3df05c5652b750f5.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41848` |
| `feeds/bodies/7a671d4b26edb874e46b3e0bdaddd5295c6059637e9482750542879e2a7a4427.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41849` |
| `feeds/bodies/ea831e0da73f64925d1657492a8be91629fd3b1bc0566d545a9006ccc0ef5e5b.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41850` |
| `feeds/bodies/d47d3e407b4cfbb995eebd89f17614e823998a54d81132419436aab4f21e6d8e.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41851` |
| `feeds/bodies/e7d12b830b5b9b4e7742e3440167040643cd408720c82ebfff7ab2869aad712a.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41852` |
| `feeds/bodies/54429d8083c54d8d2041eb9cdee243bca993ea3ebd25bf0f62bd918cdc39d669.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41853` |
| `feeds/bodies/8ff6e60b6e6a61fbcfefa5d00797e2f86caec6b229f7d7e324e4715bec1fcda0.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-41901` |
| `feeds/bodies/47eee1c6b4de94fc277c1df85582ce22f6fdda0d29a30cfb4c9bd35be44ce261.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-42198` |
| `feeds/bodies/66e61ea0fbb97c5ce6be91132e09d73754fbe98a50fc8eb4b9c8558bdc3b094c.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-42498` |
| `feeds/bodies/f3c0d96e9d95d82812740eed4027d214d96d3512b45fbd6b32aca09d0214fd22.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-43512` |
| `feeds/bodies/b7abb70f918e6ecb310755554be949ca6489b564aafd4d16e384d61915ada41b.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-43513` |
| `feeds/bodies/6cb5337bcc4a000908ddd890995680eb5ecccebe7198501e287fc6dc7376b8fb.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-43514` |
| `feeds/bodies/e97e4df5a0124091b7f23be2f34c319af0279119661e19b05b4a2fc1dc614f01.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-43515` |
| `feeds/bodies/1e7c729fe9596bf3506699554b7042fc11eb2638519086f25bec5560c63f9f85.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-47884` |
| `feeds/bodies/9ca9777263d4398cf27a3943462a1d08f8c2382010bd3498fa979ebe18a5bf72.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-49844` |
| `feeds/bodies/e0d88a1ece7731162cc04a9836f8d57cd550a7f4c58756064382c9b31d9deb60.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-50193` |
| `feeds/bodies/94ca5e1a24d5197e4962dce6780c0739c732c262d04c00f105b9483315c500c4.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-53404` |
| `feeds/bodies/1dae7b5cd187add4aaf106ebbda305f2a0958e8cb1d20d5418a1f371ef88c127.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-54512` |
| `feeds/bodies/e0887cd3d44a98db9dfd85cbaf4801d221776531fdd8733bb198ea64ec864bc6.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-54513` |
| `feeds/bodies/6cf0b38fc199e41d139664daeb1a3c9b60eb8d5eab7cce788c56c5e2e4e06e69.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-54514` |
| `feeds/bodies/549a8b62cee2b380d2cbca7af3f5f6f7d3f55a1067708dcdad7a30b84687c5d8.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-54515` |
| `feeds/bodies/62d77e2439735adbdd7436ca9a8a1723cd3cf516970439a5a652d38b643764a2.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-55276` |
| `feeds/bodies/72a5903fb3d4c1652d1c1a849d880357df55633722b3b091afd8d11f419ffac3.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-55956` |
| `feeds/bodies/8fd27991f7782dbea8d2ecbec62150b0e7b6d4064066dacd763bf105abd4d2dc.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-55957` |
| `feeds/bodies/4949aac2125720cca2264a06692a185c950165212643e4beb5689276eeb90737.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-59281` |
| `feeds/bodies/7e35ef9e3fad216b1fa5486f8c25b0fe0a0eac82e2cb773715e2affe31beb3cb.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-59889` |
| `feeds/bodies/243de878427bc4de53c63a0dd39aeca0e92b0bf262140f2960975a58eb377fc0.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-65182` |
| `feeds/bodies/ab754d0fbd929f635e3331c14ddc206593878e3ee89a2415fa01c622d302e8fa.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-65905` |
| `feeds/bodies/a4317bfd80ea84a1f3249e3b2eb624dee768142b03d80dc3ffa9fb62d307303e.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-68494` |
| `feeds/bodies/db1e997d2340b29a1009919fc41f8d797303c9bbacdaa21bd2dd909d41cf8938.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-68525` |
| `feeds/bodies/bb10e6bfb0a03d2873102747e33d1ad03f8c4433e5bfa82ab601d1d9910a7b98.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-77310` |
| `feeds/bodies/5bfcc83aa905ddc3045d8bebf8c4c2a6537bc6dbc95bacf31d6e82c4fccb28c6.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-83557` |
| `feeds/bodies/0f338e9d4acde18860c916650af5f0b2f3f55f01f4faf7bc186bef19037506e4.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-89425` |
| `feeds/bodies/1e175bbc3dff7e3dd063f67ee903efb33d69a901b5cef645dae91eec2886d1f0.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-91776` |
| `feeds/bodies/2893e9426909dbb4f94a65cfb087d59356c3aadc0621f561c67ede97cec2fff5.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-91777` |
| `feeds/bodies/2b068d19187b83cdec91c185531459e2a85c00614ffa667f88e60297bc1bb23b.json` | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-9828` |
