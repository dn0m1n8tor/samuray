## Summary

<App> correctly <protects X> — for example, when I <normal action>, it only shows "<what the restricted user sees>".

The **<UI path to the vulnerable feature>** doesn't do that check. If <precondition>, <what leaks and where>. So <who> can <what they gain> from <what the platform hides from them>. This happens even with <relevant protective setting> turned <on/off>.

I've reproduced this on <product + hosting> (<version>). <Same thing / not tested> in <sibling product>.

## Setup

Everything below was done on my own test site (`<my-test-site>`) with two accounts I own:

- **User A** – <role> (plays the victim / owner)
- **User B** – <role>, but not <higher role>

<Objects created and how they are restricted, in two or three sentences. Relevant settings.>

## Steps to reproduce

1. **As User A, <precondition action>.** <Where to click, in one sentence. Why it's normal.>

    {{<file>.png|<alt text>}}

2. **As User B, confirm you can't see <object>.** <What the platform shows.>

    {{<file>.png|<alt text>}}

3. **As User B, open <the app's own view>.** <The app hides it as expected – B only sees "…".>

    {{<file>.png|<alt text>}}

4. **As User B, <use the vulnerable feature>.**

    {{<file>.png|<alt text>}}

5. **<Look at the result>.** It contains <the leaked value, truncated: `abc123…`>. This is the request/response captured in Burp:

    {{<burp-file>.png|<alt text>}}

## It gets worse: <max-impact headline>

<Two or three sentences on the variant: lower privilege / many objects / one request.>

{{<file>.png|<alt text>}}

For comparison:
- <what is correctly blocked, e.g. a plain member without X gets `403`> – so the check exists, it's just missing here.
- <what is never included>.
- <the sibling feature that is not affected>.

## Impact

<One concrete paragraph: whose data, what kind, why it matters in this product, what the admin can't do to prevent it.>

## Suggested fix

<Do the same per-object check the <other view> already does, and respect <setting>.>

## Severity

I'd rate this **<High/Medium> – CVSS 3.1 <score>** (`<vector>`). <One sentence on the contested metric.> If you see it as <the conservative reading>, it's <fallback score>.
