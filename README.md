# Machine-Speed Attacks, Familiar Defences

We replayed a real AI-agent attack in a lab running Splunk Enterprise Security Premier Edition. This repository holds the full analysis, the five detection rules we wrote, and the data behind the charts.

**Read the full analysis, with the interactive replay: [jobertproj-sys.github.io/machine-speed-attacks/docs](https://jobertproj-sys.github.io/machine-speed-attacks/docs/)**

![Animated replay of the attack, with the findings Splunk raised at each step](docs/images/replay.gif)

## Four things that helped

1. **Out-of-the-box detections** are a great place to start. They raised 18 of 25 findings.
2. **Clean data, with assets and identities,** gives every finding context and makes grouping faster.
3. **Grouping by asset and identity** shows the full picture. All 25 findings connect through 11 machines and 4 accounts.
4. **AI triage** helps you decide faster, with a person on the final call. We used the Triage Agent in Splunk Enterprise Security.

## Results at a glance

| | |
|---|---|
| Database stolen | 30 seconds after the first request |
| Global Admin reached | 4 h 14 min |
| Findings raised | 25, in one investigation |
| Final AI triage verdict | True Positive, Critical, 96% confidence |

One attack, replayed, with rules tuned after we studied it. Read "What this does not prove" in the full analysis before you quote the 96%.

## What is here

| Folder | Contents |
|---|---|
| `docs/` | The full analysis with the interactive replay, ready for GitHub Pages |
| `detections/` | Five rules in SPL, the helper macros, and our changes to the ESCU rules |
| `data/` | Attack timeline, findings by rule, assets and identities, and AI verdicts as CSV |

The dataset itself is not included. Get it from [Hugging Face](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) and accept its terms there.

## Credit and licence

The attack, the lab and the data are the work of **Renzon Cruz**, Agentic Incident Response. Dataset: *AIR-DS-2026-001: ARTEX vs Mizan Chain*, version 1.0.0, [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). See [NOTICE.md](NOTICE.md).

The contents of this repository are shared under CC BY-NC 4.0. Not for commercial use.
