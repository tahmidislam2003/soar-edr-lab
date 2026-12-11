# SOAR + EDR Lab: LimaCharlie and Shuffle

LimaCharlie EDR catches a credential dumper (LaZagne) on a Windows 11 VM, Shuffle sends the alert to Slack and email, and an analyst decides in Slack whether to cut the machine off the network. If they click YES, Shuffle isolates the host through the LimaCharlie API and confirms it worked.

---

## Architecture

![Architecture diagram](screenshots/00_architecture-diagram.png)

The flow, start to finish:

1. LaZagne runs on the Windows VM. The LimaCharlie sensor sends the process event to the cloud.
2. My detection rule matches and creates a detection.
3. A LimaCharlie output forwards the detection to a Shuffle webhook.
4. Shuffle posts the details to Slack and email, then asks the analyst in Slack: isolate or not?
5. YES: Shuffle gets an API token, isolates the sensor, checks the isolation status, and posts a confirmation.
6. NO: a separate workflow posts a "not isolated, please investigate" message.

---

## Overview

I wanted to build the part of a SOC job that comes after the alert. Detecting something is half of it. Somebody still has to notice the alert, decide what to do, and act fast enough to matter. SOAR tools exist to cut that time down.

I followed the general idea of MyDFIR's SOAR EDR project but built it with Shuffle instead of Tines, and I kept a human in the loop. The playbook doesn't isolate anything on its own. It asks first.

---

## Lab environment

| Component | Details |
|---|---|
| Endpoint | Windows 11 VM (Proxmox VM 102), `10.10.10.141` |
| Network | Isolated lab subnet `10.10.10.0/24` behind OPNsense |
| EDR | LimaCharlie (cloud), sensor installed on the VM |
| SOAR | Shuffle (shuffler.io cloud) |
| Notifications | Slack channel `#soar-project`, email |
| Test tool | LaZagne (open source credential dumper) |
| MITRE ATT&CK | T1555 Credentials from Password Stores, T1003 OS Credential Dumping |

---

## Repo contents

| Path | What it is |
|---|---|
| `detection-rules/LaZagne-SOAR-Rule.yaml` | LimaCharlie D&R rule |
| `shuffle-workflows/` | Exports of all three Shuffle workflows. Secrets replaced with placeholders like `<YOUR_LIMACHARLIE_ORG_ID>` |
| `screenshots/` | Everything referenced below |

---

## The detection rule

```yaml
detect:
  events:
    - NEW_PROCESS
    - EXISTING_PROCESS
  op: and
  rules:
    - op: is windows
    - op: ends with
      path: event/PARENT/FILE_PATH
      value: lazagne.exe
      case sensitive: false
      not: true
    - op: or
      rules:
        - op: ends with
          path: event/FILE_PATH
          value: LaZagne.exe
          case sensitive: false
        - op: contains
          path: event/COMMAND_LINE
          value: LaZagne
          case sensitive: false
        - op: is
          path: event/HASH
          value: dc06d62ee95062e714f2566c95b8edaabfd387023b1bf98a09078b84007d5268
          case sensitive: false
respond:
  - action: report
    name: Tahmid - HackTool - Lazagne
    metadata:
      level: high
      tags:
        - attack.credential_access
```

It fires on a Windows process event when any one of three things matches: the file path ends in `LaZagne.exe`, the command line contains `LaZagne`, or the SHA-256 hash matches the known LaZagne binary.

I used three checks because each one alone is easy to dodge. Rename the file and the path check misses. Recompile it and the hash check misses. Running all three means an attacker has to beat every one of them.

The `not: true` block came from a problem I hit. Every run created two detections. LaZagne is packaged with PyInstaller, so the exe launches a second copy of itself as a child process, and both copies matched. Now the rule skips any process whose parent is already `lazagne.exe`, so one run gives one alert.

---

## Shuffle workflows

| Workflow | Job |
|---|---|
| Lima Charlie Detection (main) | Webhook trigger, Slack alert, email alert, analyst prompt, then the isolation API calls |
| LaZagne - Isolation Approval (Slack) | Subflow that builds the YES/NO message and posts it to Slack |
| LaZagne - Not Isolated | Runs when the analyst clicks NO and posts the decline message |

The isolation part is three HTTP calls:

1. `POST https://jwt.limacharlie.io` with the org ID and API key to get a short-lived JWT
2. `POST https://api.limacharlie.io/v1/<sensor_id>/isolation` with that JWT to isolate the host
3. `GET` the same URL to confirm `is_isolated: true` before telling Slack it worked

Step 3 matters to me. A 200 response on the isolate call only means the API accepted the request. The status check proves the host is actually cut off.

---

## Screenshots

### Setup and telemetry

#### 1. Sensor online
![Sensor online](screenshots/01_limacharlie-sensor-online.png)

The Windows VM (`desktop-ihqq71k`) shows up in LimaCharlie as online and not isolated. The other three entries are LimaCharlie extensions, not real machines.

#### 2. LaZagne file path in the timeline
![File path](screenshots/02_telemetry-file-path.png)

Before writing the rule, I ran LaZagne once and looked at the raw `NEW_PROCESS` event to see which fields I could match on. First one: `FILE_PATH`.

#### 3. Command line field
![Command line](screenshots/03_telemetry-command-line.png)

Same event, `COMMAND_LINE` field. This catches the tool even if it runs from a different folder.

#### 4. SHA-256 hash
![Hash](screenshots/04_telemetry-sha256-hash.png)

The `HASH` field. This one still matches if someone renames the file.

### Building and testing the rule

#### 5. Rule tested against a past event
![Rule test](screenshots/05_dr-rule-test-matched.png)

LimaCharlie lets you test a rule against an event that already happened. It matched on the file path check and short-circuited the other two.

#### 6. LaZagne run on the VM
![LaZagne executed](screenshots/06_lazagne-executed.png)

Running LaZagne after the rule went live. It dumped local account hashes and LSA secrets. I blacked out the hash for my own user account.

#### 7. Detection generated
![Detection generated](screenshots/07_detection-generated.png)

The rule fired. You can see two detections for one run here. That's the PyInstaller duplicate I described above, and it's what led me to add the parent process exclusion.

#### 8. Detection details
![Detection fields](screenshots/08_detection-fields-matched.png)

The detection JSON with the command line, file path, and hash all present. This JSON is what gets sent to Shuffle.

### Getting the alert to Shuffle

#### 9. LimaCharlie output
![Webhook output](screenshots/09_limacharlie-webhook-output.png)

An output named "Shuffle send" streams every detection to the Shuffle webhook URL.

#### 10. Shuffle receives it
![Webhook received](screenshots/10_shuffle-webhook-received.png)

The Shuffle run showing the detection arrived, with `cat: Tahmid - HackTool - Lazagne`.

#### 11. Main workflow
![Main workflow](screenshots/11_shuffle-main-workflow.png)

The whole main workflow. Left branch formats and sends the Slack alert, middle sends the email, right branch is the analyst prompt and the three isolation calls.

### Alerting

#### 12. Slack alert
![Slack alert](screenshots/12_slack-alert.png)

The alert in `#soar-project`: time, hostname, internal IP, PID, command line, file path, sensor ID, and a link straight to the event in LimaCharlie. I wrote a small Python step to build this message because the raw JSON was unreadable in Slack.

#### 13. Email alert
![Email alert](screenshots/13_email-alert.png)

Same details by email, as a backup in case nobody's watching Slack.

#### 14. Analyst decision in Slack
![Analyst decision](screenshots/14_slack-analyst-decision.png)

The approval message with YES and NO links. The workflow pauses here until somebody clicks one.

#### 15. Approval subflow
![Approval subflow](screenshots/15_isolation-approval-subflow.png)

The small subflow that builds and sends that message.

### Path 1: analyst approves

#### 16. Approve prompt
![Approve prompt](screenshots/16_approve-prompt.png)

Clicking YES opens this page with the full context: severity, MITRE techniques, host, user, file, and command line. The analyst can review it one more time before hitting Continue.

#### 17. Workflow completes
![Workflow success](screenshots/17_workflow-success.png)

Every node green: token request, isolate, status check, Slack confirmation.

#### 18. LimaCharlie shows the host isolated
![Sensor isolated](screenshots/18_limacharlie-sensor-isolated.png)

The sensor's Isolated column now reads "Isolated". It's still online, because LimaCharlie keeps the sensor's own connection open so you can keep investigating.

#### 19. VM can't reach the internet
![Ping failed](screenshots/19_vm-ping-failed.png)

Pinging 8.8.8.8 from the VM fails with 100% loss. This is the real proof. The dashboard saying "isolated" is nice, but this shows the machine actually lost network access.

#### 20. Isolation confirmed in Slack
![Isolation confirmed](screenshots/20_slack-isolation-confirmed.png)

The confirmation message with `is_isolated: True` from the status check, plus how to undo it (Sensors, then Rejoin Network).

### Path 2: analyst declines

#### 21. Decline prompt
![Decline prompt](screenshots/21_decline-prompt.png)

Clicking NO gives the analyst a box to explain why. Leaving a reason helps the next person who looks at the alert.

#### 22. Decline workflow
![Not isolated workflow](screenshots/22_not-isolated-workflow.png)

A separate workflow handles the NO path, so a declined alert doesn't just disappear.

#### 23. Decline message in Slack
![Decline message](screenshots/23_slack-decline-message.png)

Slack gets a clear "NOT isolated, please investigate" note with the time and the Shuffle run ID for tracking.

---

## Security decisions

Why ask a human first? Isolation is disruptive. A false positive that auto-isolates the CFO's laptop costs real money and trust. For a credential dumper I'd consider auto-isolation in a mature environment, but only after the rule has a track record. Asking first is the safer place to start.

Why a least-privilege API key? The LimaCharlie key in Shuffle only has `sensor.get` and `sensor.task`. That's enough to isolate a host and check its status, and nothing else. If Shuffle got compromised, that key couldn't delete rules, change outputs, or touch org settings.

Why a JWT instead of passing the key directly? LimaCharlie's API expects a short-lived JWT. The workflow trades the API key for a fresh token on every run, so the long-lived key never goes into the isolation request itself. The key lives in a Shuffle workflow variable, not hardcoded in any node.

Why HTTP nodes instead of Shuffle's LimaCharlie app? The community app hung on Shuffle cloud and sent the raw API key where LimaCharlie wanted a JWT. Three plain HTTP requests were easier to debug and I knew exactly what each one sent.

---

## Problems I ran into

- Duplicate detections. LaZagne spawns a child copy of itself. Fixed with the parent process exclusion in the rule.
- Email approval links didn't work. Shuffle's User Input in Email mode sent links that never resumed the workflow. I switched to Subflow mode and posted the links in Slack.
- Shuffle lost its environment. Every run failed with "No active env found for org." I fixed it through the Shuffle API, but the webhook URL changed during the outage, so I had to update the LimaCharlie output to point at the new URL. Integrations can break without telling you, so I check the whole chain after any change.

---

## Skills demonstrated

- EDR deployment and telemetry analysis (LimaCharlie)
- Detection engineering: writing and tuning a D&R rule, fixing duplicate alerts
- SOAR playbook design with human in the loop approval (Shuffle)
- REST API automation: JWT auth, sensor isolation, status verification
- Slack and email alert integration with webhooks
- Incident response: host containment and verification
- MITRE ATT&CK mapping (T1555, T1003)
- Least privilege API key design and secret handling
