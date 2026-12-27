# Operational Deployment Guide

This guide gives the instructions to deploy PromptShield, configure payment collection, and withdraw money.

## 1. Capital Allocation

The permitted capital is $20 USD ($40 AUD).

### Option A: Zero Initial Cost (Recommended)

- Total initial spend: $0.00 USD.
- Hosting: Cloudflare Pages or GitHub Pages (free plan).
- Payment processor: Gumroad or Lemon Squeezy (charges a percentage fee only when a sale occurs).
- Remaining balance: $20.00 USD.

### Option B: Custom Domain Name

- Spend: $10.00 to $12.00 USD per year.
- Action: Register a domain name (for example, `promptshield.dev`) with Cloudflare Registrar.
- Remaining balance: $8.00 to $10.00 USD.

## 2. Published Product and Payout Setup

Three products are published on Gumroad. The code `LAUNCH20` takes 20 percent off each.

| Product | Page | Solo price |
|---|---|---|
| Pro | [promptshield-pro](https://lorthris.gumroad.com/l/promptshield-pro) | $19 USD |
| Guard | [promptshield-guard](https://lorthris.gumroad.com/l/promptshield-guard) | $19 USD |
| Suite | [promptshield-suite](https://lorthris.gumroad.com/l/promptshield-suite) | $29 USD |

After a release, put it in the shop with the command below. It needs the `gumroad` CLI on `PATH` and its token in the environment variable `GUMROAD_ACCESS_TOKEN`. [AGENTS.md](AGENTS.md) shows how to supply the token. The command builds the archive and takes the texts from `distribution/gumroad/`. Without `--apply` it only shows what the shop holds. It names a Receipt tab with an old file name; change that text by hand on Gumroad, because the CLI cannot.

```bash
python distribution/gumroad/publish.py --apply
```

### Bank Setup on Gumroad

Open [Settings → Payments](https://gumroad.com/settings/payments) to check your payout method and verification status. For a new Australian bank payout setup, enter the bank details Gumroad requests and complete any outstanding verification steps.

## 3. Deploy the Web Showcase (Zero Cost)

Deploy the files in `docs/` (or `web/`) to make the interactive sandbox public.

### Method 1: Cloudflare Pages

1. Log in to your Cloudflare dashboard.
2. Select **Compute (Workers & Pages)** -> **Create Application** -> **Pages**.
3. Drag and drop the `docs/` directory into the browser.
4. Your site will be live immediately on a free `*.pages.dev` address.

### Method 2: GitHub Pages

1. Create a public repository on GitHub (using `gh repo create promptshield --public`).
2. Push this repository to GitHub.
3. In repository settings, set **Pages** to deploy from the `master` branch under the `/docs` folder.

## 4. When to Collect Money

On 29 November 2026, the PromptShield account owner confirmed a weekly payout schedule and a minimum threshold of $100. The owner did not confirm the threshold currency, payout method or deposit currency.

Gumroad's published rules, checked the same day, list a standard minimum of US$100. For Australian bank payouts, Gumroad sends AUD on Wednesday and the bank can take another two to seven business days to credit the deposit. [Gumroad payout guide](https://gumroad.com/help/article/13-getting-paid)

Before budgeting for a deposit, check the current settings in **Settings → Payments**. After account review, the [Payouts dashboard](https://gumroad.com/payouts) shows the scheduled date. Confirm receipt against the bank deposit.

- **Taxes:** The Merchant of Record automatically collects and remits goods and services tax (GST) and international value-added tax (VAT).

## 5. Traffic and Distribution

To generate sales without advertising expenses:

1. Post a **Show HN** on Hacker News: "Show HN: PromptShield - Offline secret scrubber for AI prompts".
2. Post on relevant technical forums: Reddit `r/programming`, `r/LocalLLaMA`, and `r/ClaudeAI`.
3. Keep the code source-available on GitHub and sell commercial licences for Pro, Guard and Suite.
