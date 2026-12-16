# Revenue switches

Everything ships **off**. Each item turns on by editing `site/support.json` on github.com
(open the file, click the pencil, edit, commit to `main`). The next deploy picks it up.

| What | Where it shows | Turn it on |
| --- | --- | --- |
| Weekly email | Every footer | Make a free Kit (kit.com) landing page; paste its https link into `newsletter_url` |
| Sponsorship | Every footer | Set up GitHub Sponsors (0% fee from personal accounts); paste your sponsors page link into `sponsor_url` |
| Training links | Weekly digest page (`/digest/`) | After Hack The Box or TryHackMe approves you on Impact, paste your link into that entry's `url` and set `enabled` to `true` |

## The weekly digest

Each run writes `site/digest/index.html` (public "This week" page) and `site/digest/email.txt`,
a plain-text draft with a subject line. Once a week, open
`<site>/digest/email.txt`, paste it into your email tool, and send. Every figure in it is CISA's,
FIRST's or NIST's; nothing is scored by us.

## Rules the code enforces

- A paid link appears only when `enabled` is `true` and the URL starts with `https://`.
- Paid links always show the `disclosure` line and carry `rel="sponsored"`.
- They sit below the data and never change any ranking.
