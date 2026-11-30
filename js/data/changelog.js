/* Release history — the single source of truth for both the in-app "What's new"
   page and CHANGELOG.md (run tools/changelog.py to regenerate the file).
   Plain JSON after the "=", like the other data files. Newest first.
   Each change has a type: "added" | "changed" | "fixed" | "removed". */
const CHANGELOG_DATA = [
{
  "version": "2.3",
  "name": "Link guide",
  "date": "2026-11-30",
  "summary": "Linking in the notebook is easy to find: a [[ Link button in the editor, a short guide, and indicator types that narrow the picker.",
  "changes": [
    {"type": "added", "text": "A [[ Link button in the notebook toolbar opens the link picker, the same as typing [[."},
    {"type": "added", "text": "Links and the graph: a guide to every kind of link, with examples, from the toolbar, the notebook home and the graph. It opens the worked example or the graph."},
    {"type": "added", "text": "[[ip:, [[domain:, [[email:, [[hash:, [[wallet: and other indicator types narrow the picker to that type."},
    {"type": "fixed", "text": "Hidden Unicode test inputs are now written as \\u escapes, so GitHub no longer warns about them. Behaviour is unchanged."}
  ]
},
{
  "version": "2.2",
  "name": "Vault graph",
  "date": "2026-11-30",
  "summary": "The notebook graph works the way an Obsidian vault does, and a sample investigation shows how notes, the case and its data connect.",
  "changes": [
    {
      "type": "changed",
      "text": "Notebook → Graph: dots sized by how many links they have and coloured by notebook; cases, vault entries, evidence and indicators that pages link to in their own colours, and pages not created yet as hollow dots. Drag a dot and its links follow; hover lights a dot's neighbours; “Find a page” picks out matches; “Around this page” shows only what is one to three links out; the legend turns each notebook and kind on and off. Well-linked pages keep their names at any zoom, the rest show as you zoom in. Cases, evidence and indicators now show by default."
    },
    {
      "type": "added",
      "text": "Sample: “Op Lantern vault” — an investigation kept the way people keep an Obsidian vault: a start page that maps everything, a page for each person, account, server and technique, a dated page for each day of work, and [[links]] throughout to each other, to the case, its vault entries, its evidence and its indicators. Added once to workspaces with the Op Lantern sample; delete it and it stays deleted."
    }
  ]
},
{
  "version": "2.1",
  "name": "Explorer",
  "date": "2026-11-30",
  "summary": "A new way to read the timeline: pick any time range, drag across a chart, and read the case as episodes, days and bursts — one line per event, with insights worked out from what is in view.",
  "changes": [
    {
      "type": "added",
      "text": "Timeline → Explorer: the timed records of a case as episodes (split by long silences), days and bursts of activity, each burst named by the attack steps or the kind of activity in it. One line per event — time, the gap since the one before, source, host, what it says and its entities. Repeats fold into one line (“×24 machine-account logons, every 15 min”); routine bursts start closed. Once chosen, Explorer is what the timeline opens with."
    },
    {
      "type": "added",
      "text": "Time ranges: All, the last 1 hour, 24 hours, 7 or 30 days (and 15 minutes to a year), ending at the case’s latest event, now, or the selected event; an exact From / To in your time zone; earlier, later and zoom out ([ ] and −); “this day only” on every day; and “what happened around it” (± 5 minutes, 1 hour, 1 day) for the selected event. The chart above the list sizes its bars to the range, squeezes long empty stretches into a labelled gap, and takes a drag to pick a range or a click to zoom in; a thin strip shows the whole case."
    },
    {
      "type": "added",
      "text": "Insights beside the list, from what is in the range and the search: password guessing that worked, how long an attacker was active and through which steps, logs cleared, files taken and by how many addresses, ways back in left behind, regular call-home traffic, values seen again episodes apart, the money trail and your findings. Click one to list only its events. The search gains sev: (finding, flagged, note) and stage: (an attack step)."
    },
    {
      "type": "changed",
      "text": "Large cases stay smooth in Explorer: the range is found without scanning, records are labelled once per change, long bursts come 200 rows at a time and only the rows near the screen are drawn."
    },
    {
      "type": "changed",
      "text": "Playbooks: the steps no longer repeat “Open in <case>” on every line — the case is named once above them, and answered steps say so quietly."
    },
    {
      "type": "changed",
      "text": "Threat Intel opens on News, and with live feeds on, News fetches what is new by itself when you open it (at most every ten minutes) — no need to press Refresh."
    },
    {
      "type": "changed",
      "text": "Entities → Personas: each card is as tall as what it holds, and the cards pack together like a board instead of stretching to the tallest in the row."
    },
    {
      "type": "fixed",
      "text": "The case picker beside “Add to … vault” in the details panel sat higher than the button; it is level again."
    },
    {
      "type": "added",
      "text": "Today: every reminder can be snoozed until tomorrow or dismissed (with Undo). A dismissed reminder comes back only when what it says changes; “Show them again” brings back everything set aside."
    },
    {
      "type": "fixed",
      "text": "Vault: the views and categories on the left stay in place while the entries scroll. Add to vault: the list of types scrolls inside the dialog instead of the whole dialog moving."
    },
    {
      "type": "changed",
      "text": "README: shorter — what it does, privacy, how to run it and the release steps."
    }
  ]
},
{
  "version": "2.0",
  "name": "Follow the circle",
  "date": "2026-11-30",
  "summary": "Follower lists from Instagram, TikTok and X downloads set side by side, a bookmark that sends any page to Capture, and a changed bank account or wallet on a saved page called out first.",
  "changes": [
    {
      "type": "added",
      "text": "Follower overlap (Infrastructure → Accounts): drop the follower and following lists from an Instagram, TikTok or X data download into Capture, say whose account they are, and the lists of the case are set side by side — accounts that follow each other, who sits in more than one circle (mutual or one way), accounts that started following several subjects within days of each other, and how much two circles overlap. The strongest of these join In short. Nothing is looked up; X archives list account numbers, not names."
    },
    {
      "type": "added",
      "text": "Capture from any page (Settings): a bookmark for your bookmarks bar. On any page it sends the address, the title, the text you selected and the time: a copy of OSINTrix served from a website opens with Capture filled in (the values travel after the “#”, which is never sent to a server); a copy opened as a file gets them copied for you to paste. Nothing is saved until you press Save, and an address that is not a web address is dropped."
    },
    {
      "type": "added",
      "text": "Changes over time: when a saved page's bank account, wallet, phone number or email address changed between two captures, it is shown first, and a changed bank account or wallet is a strong finding in In short — payments now go somewhere else."
    }
  ]
},
{
  "version": "1.99",
  "name": "Sharper",
  "date": "2026-11-30",
  "summary": "A cleaner type scale on every screen, a case header that stays put, a graph that opens where it matters — and mail threads, Outlook messages, a one-page brief in the report and a daily watchlist digest.",
  "changes": [
    {
      "type": "changed",
      "text": "Text uses one scale everywhere: six sizes for body text (11 to 16 px) instead of eleven that differed by half a pixel, and the odd heading sizes join their neighbours. Nothing gets smaller."
    },
    {
      "type": "changed",
      "text": "Every tab of a case has the same header, so switching tabs never moves the page. The breadcrumb above the case name is gone; Cases is in the sidebar."
    },
    {
      "type": "changed",
      "text": "A graph too big to show whole with readable names opens on where it is most connected, clear of the “not on the graph yet” bar; Fit (0) still shows all of it."
    },
    {
      "type": "changed",
      "text": "Dashboard: with fewer than three days of evidence, Activity says it in words instead of drawing one lonely bar."
    },
    {
      "type": "changed",
      "text": "An empty date or time in the note composer reads as a hint, not a value, and the pickers' own icons are quieter. Certificates has a page title like every other page."
    },
    {
      "type": "added",
      "text": "Mail: Outlook .msg messages (headers, recipients, sender checks, text and attachment fingerprints; the original file is kept), conversations that answer each other, a First contact list of when each outside sender first wrote and to whom, and a reply that answers nothing — a made-up “RE:” — pointed out."
    },
    {
      "type": "added",
      "text": "The Executive and Full reports have “What the analysis found”: the strongest In short sentences of every Infrastructure area, unless that area is already in Findings."
    },
    {
      "type": "added",
      "text": "Watchlist: notices can come once a day, as one summary, instead of for each important change; the page says what changed since you last looked."
    },
    {
      "type": "added",
      "text": "The sample cases offer a sample mailbox in Infrastructure → Mail, so the Mail view can be tried without your own mail. Your own cases never get it."
    },
    {
      "type": "changed",
      "text": "Reading a big mailbox keeps the page responsive and says how far it is."
    }
  ]
},
{
  "version": "1.98",
  "name": "Mail",
  "date": "2026-11-29",
  "summary": "Mailboxes and saved emails come into a case: each message a record, and the mailbox read as a whole — the same lure sent to many people, mail written as your organisation from elsewhere, replies diverted, disguised links and attachments.",
  "changes": [
    {
      "type": "added",
      "text": "Drop an .mbox mailbox (Thunderbird, Apple Mail and Google Takeout save them) or .eml messages into Capture, or use Import mail. Each message becomes a record: sender and shown name, recipients, the sender checks the receiving server recorded (SPF, DKIM, DMARC), where replies go, the server it came from, its links, and each attachment's name, type, size and SHA-256 — the attachments themselves are not kept. Addresses, domains, links and wallets are picked out as in any record. A single .eml keeps its original file. A message already in the case is not added twice."
    },
    {
      "type": "added",
      "text": "Infrastructure → Mail reads the mail of the case together, with In short at the top: the same message sent to many people, mail that writes as your organisation from another domain or from a domain made to look like it, several sender domains sent from one server, replies that go to another domain, attachments dressed as documents, links that show one address and open another, a first message from an outside address asking for payment to a new account, and failed sender checks. Below: the messages sent to many, every sender with what to check, who writes to whom, and the messages with a search."
    },
    {
      "type": "added",
      "text": "Send times from a mailbox go to Active hours, like posts from a chat export."
    },
    {
      "type": "added",
      "text": "A mailbox of thousands of messages stays quick: every message goes into the mailbox's index, and up to 2,000 become records of their own — those with failed checks, risky attachments, disguised links or payment requests first."
    }
  ]
},
{
  "version": "1.97",
  "name": "Polish",
  "date": "2026-11-29",
  "summary": "A pass over every screen on desktop and phone, in both themes: what looked wrong is fixed, and imported post times no longer stretch a case to today.",
  "changes": [
    {
      "type": "fixed",
      "text": "Post times imported for Active hours, from a chat export or a pasted list, are placed on the timeline when the posts start, not at the moment of import. Before, they stretched the case's span — on the Overview, the timeline and the report's bottom line — to the day they were added."
    },
    {
      "type": "fixed",
      "text": "Decoder on a phone: the Operation list is the only picker; the desktop row of operation buttons no longer runs off the edge under it."
    },
    {
      "type": "fixed",
      "text": "Reference on a phone: “worth a look” stays on one line, and the arrow-key hint, which means nothing on a touch screen, is left out."
    },
    {
      "type": "fixed",
      "text": "Help on a phone: the Popular questions row fades at the edge like the other rows that scroll sideways."
    },
    {
      "type": "fixed",
      "text": "Threat Intel: an empty stack reads 0 products listed, like the other tiles, instead of a lone dash."
    },
    {
      "type": "fixed",
      "text": "Dashboard: “1 feed item mentions your entities”."
    },
    {
      "type": "fixed",
      "text": "Domains & addresses: a row with no source record no longer has an empty button in its last column. The Toolbox's Import and Add tool buttons keep their names for screen readers on a phone, where only their icons show."
    }
  ]
},
{
  "version": "1.96",
  "name": "In short, everywhere",
  "date": "2026-11-29",
  "summary": "Every Infrastructure area now opens with what it found, in a few sentences marked strong or moderate, each leading to its detail — and one click keeps them in the report.",
  "changes": [
    {
      "type": "added",
      "text": "In short at the top of Domains & addresses, Money, Accounts and Active hours, as on the Chat network: names that share a certificate, a registrant or a verification token; addresses many names resolve to; a collection point, a peel chain or money passing straight through; addresses spent together; accounts made within days of each other or renamed; two names that keep the same hours, who sleeps on which clock, an account with no night. Each finding is marked strong or moderate and leads to the owner, the person, the facts or the records behind it."
    },
    {
      "type": "added",
      "text": "A name, address or wallet an area found that the rest of the case also holds — an address from the DNS results that is also in the event log and CloudTrail — is pointed out, with one click to list those records."
    },
    {
      "type": "added",
      "text": "“Add to the report” keeps an area's findings as one finding in the case, in plain sentences with their strength, so they appear in the report; adding again updates it rather than adding a second."
    },
    {
      "type": "fixed",
      "text": "Search and the Refang tool now undo every defanged form the extractor does — evil(dot)com, [:], [/], h[t]tp — not only hxxp and [.]."
    },
    {
      "type": "added",
      "text": "tools/lint.py, run by the tests: a name defined at the top of two scripts, an action defined in two tables or missing from the dispatcher, a script index.html does not load, and package.json out of step with the app version. tools/stamp.py now keeps package.json's version in step."
    }
  ]
},
{
  "version": "1.95",
  "name": "The chat network as a brief, with the people drawn",
  "date": "2026-11-28",
  "summary": "Infrastructure → Chat network reads like an analyst's brief: a few findings with how sure they are, a picture of who repeats whom, one post's spread drawn out, what the chats name and where else it turns up, and the private chat in its own words.",
  "changes": [
    {
      "type": "changed",
      "text": "“In short” states what the chats show in sentences marked strong or moderate: a channel whose every post turns up in a private group a minute later, accounts pasting another's posts word for word (and whether they were made days before), the widest spread, what a private group names, names that turn up elsewhere in the case, renamed accounts. Each leads to its detail."
    },
    {
      "type": "added",
      "text": "“Who is connected to whom”: the chats as rooms with their accounts in them, and a line wherever one account repeated another's words — solid when forwarded, dashed when pasted — with how often and how fast. Pick an account to see what it does here in sentences, who it is tied to, what it names and its own messages."
    },
    {
      "type": "added",
      "text": "“What they name”: each address, domain, wallet, email or handle in the chats, who said it first and in which words, and how many other records of this case (and other cases) hold it — an address from the staff chat that is also in the event log and CloudTrail shows here. One click lists those records."
    },
    {
      "type": "added",
      "text": "“How a post spread” draws the widest one, chat by chat with the minutes between; “in their own words” lists the private chat's messages in order, copies left out."
    },
    {
      "type": "removed",
      "text": "The path groups and the account table from 1.94."
    }
  ]
},
{
  "version": "1.94",
  "name": "A chat network you can read",
  "date": "2026-11-28",
  "summary": "Infrastructure → Chat network is rebuilt around what an investigator asks: what stands out, how posts travelled (with their words), who the accounts are, and where it all came from.",
  "changes": [
    {
      "type": "changed",
      "text": "“What stands out” opens the page: a few plain sentences — the path posts took and how long each chat took to repeat them, the accounts posting the same words, accounts made just before they posted, renamed accounts, sources that also feed another case — each leading to its detail."
    },
    {
      "type": "changed",
      "text": "“How posts travelled” replaces the push and copy-paste lists: shared posts are grouped by the path they took between chats, and each shows its words, then every copy — who, in which chat, how long after the first, and whether it was forwarded, pasted or the original."
    },
    {
      "type": "changed",
      "text": "“Accounts” gives one row per account across the chats, with its signals as labels (made days before posting, renamed, first with shared posts, same words as others, which channels it forwards from); the ones with signals come first, and a row opens the account."
    },
    {
      "type": "removed",
      "text": "The six number tiles and the forward map; the chats and sources are two plain tables at the end, the sources showing which chats each one feeds."
    },
    {
      "type": "fixed",
      "text": "On a phone, the account list becomes stacked rows with the signals in view instead of a table that scrolled sideways."
    }
  ]
},
{
  "version": "1.93",
  "name": "A watchlist that keeps a record",
  "date": "2026-11-28",
  "summary": "Watched indicators are compared on far more than their reputation: where they point, their mail, certificates, subdomains, registrar and registry status, and money moving through watched wallets. Your own checks build a first-seen/last-seen history, changes can go straight into the case as dated evidence, and each item gets a note, its own interval and a mute. Desktop notices are opt-in.",
  "changes": [
    {
      "type": "added",
      "text": "The watchlist now notices a domain moving to a new address or network, getting mail set up, a new certificate or subdomain, a registrar transfer or renewal, being suspended (client or server hold) or lifted, and going dark or coming back; an address changing its open ports, reverse name or network; a CVE becoming exploited or its EPSS jumping. Only the sources you have switched on are asked, and a field is compared only when both checks have it, so an older snapshot is not reported as all new."
    },
    {
      "type": "added",
      "text": "Bitcoin and Ethereum addresses can be watched: new transactions and balance changes are reported, from mempool.space and Blockscout when they are switched on."
    },
    {
      "type": "added",
      "text": "Your own passive-DNS history: each watched item keeps what your checks have seen (addresses, name and mail servers, aliases, reverse names, networks, registrars, holds) with first and last seen, so the record stays after the infrastructure moves. Open it with the sliders button on the item's row."
    },
    {
      "type": "added",
      "text": "“Add to case” on a change keeps it as dated evidence in every case that holds the indicator, with its time, source “watchlist” and the new values as entities; never twice. An item can be set to add every change by itself."
    },
    {
      "type": "added",
      "text": "Per item: a note on why you watch it, its own check interval (hourly to weekly, even with the list's checks off) and a mute that keeps changes without notices."
    },
    {
      "type": "added",
      "text": "“Notify me” shows a desktop notice when an important change is found while OSINTrix is in the background. Off by default; in discreet mode the notice does not name the indicator. Checks still run only while OSINTrix is open, and catch up when it is opened again."
    },
    {
      "type": "changed",
      "text": "Importing a workspace keeps watch history, notes and filing settings, but never an item's check interval: a file cannot make this browser go online more often."
    },
    {
      "type": "changed",
      "text": "Infrastructure → “Chats” is now “Chat network”, with a line saying what it shows (how posts travel between chats) and a “Read the messages” button that opens the chat records themselves, one per author."
    }
  ]
},
{
  "version": "1.92",
  "name": "Forensic files in the sample case, and a steadier timeline",
  "date": "2026-11-28",
  "summary": "Op Lantern's sample gains a victim's browser profile, the shop's Windows event log and its CloudTrail, read by the same readers as yours; long timeline records stop jumping under the pointer; Blackbook coverage goes to the ATT&CK Navigator.",
  "changes": [
    {
      "type": "added",
      "text": "The sample case Op Lantern now has a victim's Chrome profile (her searches, the fake refund portal, the confirmation code she typed, shown masked, and the receipt she downloaded), the Security log of the real shop's office PC (a password spray from the portal's server, then a remote desktop session that copies the customer list) and the shop's CloudTrail (the stolen backup key used from the same address, a new key made, logging nearly stopped, and the key used again from the server the portal moved to). Each is read by the browser-profile, event-log and cloud-log readers, kept as a file with its hash, and joined to the scam by its addresses."
    },
    {
      "type": "added",
      "text": "Browser profile: “Try an example profile” opens the sample victim's profile in one click."
    },
    {
      "type": "added",
      "text": "Blackbook: your coverage downloads as an ATT&CK Navigator layer, each technique coloured by the best status you gave a play for it, with the plays in its comment."
    },
    {
      "type": "changed",
      "text": "Cloud logs sent to the timeline are titled with what happened, the object, who and from where (“GetObject · exports/orders.csv · office-backup · 198.51.100.23”), not the event name alone."
    },
    {
      "type": "fixed",
      "text": "A long record on the timeline no longer opens up under a passing pointer and pushes everything below it away; it opens when you choose it or reach it with the keyboard."
    },
    {
      "type": "fixed",
      "text": "On a phone, a long line in a two-column screen (Settings' recent changes, for one) no longer makes the page wider than the screen."
    }
  ]
},
{
  "version": "1.91",
  "name": "A sample case with everything in it, and a Blackbook you can work through",
  "date": "2026-11-27",
  "summary": "Op Lantern's sample now holds chats, pictures, a place found by geolocation and a Word file with a past; the Blackbook was redrawn and gained sweeps, coverage and new plays.",
  "changes": [
    {
      "type": "added",
      "text": "The sample case Op Lantern now has Telegram and Discord chats (a channel, the staff group with a renamed member, and a post pushed into several chats within minutes), a photo with camera and GPS, a picture with its metadata stripped that is geolocated in “Where was this taken?”, a screenshot, and a Word handbook whose tracked changes, comment and hidden text point back at the subject. They are read by the same importers as your own files, so Chats, Active hours, Media, Places and the File inspector all have something to show. A workspace that already has the sample gets them once."
    },
    {
      "type": "added",
      "text": "Blackbook: sweeps — ordered sets of plays for one situation (a new environment, a ransomware warning, an identity takeover, a leaked cloud key, a breached supplier), each step saying why it comes next."
    },
    {
      "type": "added",
      "text": "Blackbook: your coverage. Mark each play to do, hunted or detecting; the list, each stage of the attack and every sweep show how far you are. Kept in this browser."
    },
    {
      "type": "added",
      "text": "Blackbook: four new plays where it was thinnest — network scanners and share hunting, cloud discovery from a stolen identity, cloud data held to ransom, ESXi backdoors through unsigned VIBs — three more campaigns (Akira, Cl0p and MOVEit, Change Healthcare), and Microsoft Defender hunts for eight plays that only had Sigma. Every new Sigma rule is proven like the rest."
    },
    {
      "type": "changed",
      "text": "Blackbook redrawn: a compact header with the counts, one bar for the parts and search, the plays as a calm list grouped by stage with your coverage beside it, and each play in the order the work happens — understand, detect, hunt, triage, respond, harden, prove — with a contents list, hunts that wrap instead of running off the page, and links to the campaigns and sweeps it belongs to. Underground and OSINT read as a reference: each point beside its explanation."
    }
  ]
},
{
  "version": "1.90",
  "name": "The Blackbook, locked and deepened",
  "date": "2026-11-26",
  "summary": "The Blackbook's contents are encrypted with the owner's passphrase, and every play became a full dossier.",
  "changes": [
    {
      "type": "changed",
      "text": "The Blackbook asks for a passphrase and decrypts in the browser (AES-256-GCM, key from PBKDF2-SHA256 with 600,000 iterations). Only the encrypted file is published; the readable source stays on the owner's machine."
    },
    {
      "type": "changed",
      "text": "Every Blackbook play is now a dossier: where it was seen in the wild, the exact events and fields to read, what to do when the hunt fires, how to respond, and how to prove the detection works — with severity, signal quality and platforms at a glance."
    },
    {
      "type": "added",
      "text": "Thirty-three new plays for today's attack surface: AD CS certificates, delegation and shadow credentials, forged tickets, the DPAPI backup key, LAPS and AdminSDHolder, DCShadow, GPO deployment and “ESX Admins”; DLL side-loading, COM hijacking, browser extensions, Office add-ins, accessibility backdoors and RDP hijacking; macOS stealers; token replay, Conditional Access tampering, cloud run-command, metadata credentials, storage, serverless and LLMjacking; Okta, Google Workspace, GitHub and CI, Snowflake; ESXi ransomware. Every new Sigma rule is proven like the rest."
    },
    {
      "type": "added",
      "text": "The Blackbook's Hunt view is a coverage matrix you can filter by platform, severity and proven Sigma rule; a Doctrine tab sets out a hunt from start to finish and the telemetry to switch on first."
    },
    {
      "type": "added",
      "text": "“Remember on this device” keeps the derived key in this browser as a key that can be used but not read back; Lock forgets it."
    },
    {
      "type": "added",
      "text": "Keyboard shortcuts list the graph's selection keys: Shift+drag, Ctrl+click, Space and Ctrl+A."
    }
  ]
},

{
  "version": "1.89",
  "name": "A curated toolbox, many nodes at once, and the Blackbook",
  "date": "2026-11-26",
  "summary": "A toolbox cut down to what practitioners use, selecting several graph nodes to act on together, and a private page for the owner.",
  "changes": [
    {
      "type": "added",
      "text": "The Blackbook — a private page for the owner, reached by typing its name in search or from the foot of Tradecraft."
    },
    {
      "type": "added",
      "text": "Graph: select many nodes — Shift or Ctrl+click, Shift+drag a box, or turn on Select and just drag. A bar marks them all malicious, suspicious or benign, sets priority, tags, stars, watches, arranges them in a circle or grid, exports CSV or deletes them, each with one undo. Drag one and they all move; right-click acts on all of them."
    },
    {
      "type": "added",
      "text": "Graph from the keyboard: Space adds the node in focus to the selection, Ctrl+A selects all, Esc lets go."
    },
    {
      "type": "changed",
      "text": "Toolbox curated: 169 maintained tools that are used in real investigations, mostly free or open source, each saying what it is actually for, with its licence first. New: CyberChef, Hayabusa, Chainsaw, Volatility 3, KAPE, Eric Zimmerman's tools, Ghidra, abuse.ch, LOLBAS and GTFOBins, Microsoft 365 response tools, ship and flight tracking, company registries and crypto explorers. 32 of them open straight on a value from your case."
    },
    {
      "type": "removed",
      "text": "From the toolbox: US people-search and data-broker sites, dead and retired services, and paid-only enterprise products. Tools you starred, pinned, used or edited stay; tools that moved address keep your stars and notes."
    }
  ]
},

{
  "version": "1.88",
  "name": "Privacy, undo, keyboard and the tour",
  "date": "2026-11-26",
  "summary": "A privacy audit, undo where it was missing, the graph by keyboard, and a tour of both sample cases.",
  "changes": [
    {
      "type": "added",
      "text": "Security → Discreet titles and alerts: keeps case names out of the browser tab, the taskbar and your browser history, and reminder alerts outside the app say only that a reminder is due."
    },
    {
      "type": "fixed",
      "text": "The browser no longer keeps what you type into OSINTrix forms for its own autofill — a subject's email, a phone number or a source's name could otherwise be offered back on other sites, outside the workspace and its encryption."
    },
    {
      "type": "added",
      "text": "Undo right after deleting a Story claim or a request for comment, deleting a case template, and removing a file from a record (the file itself goes only once Undo has had its chance)."
    },
    {
      "type": "added",
      "text": "The graph by keyboard: Tab reaches it, the arrow keys move to the nearest entry that way with its details alongside, Enter opens it, Shift+F10 its menu, + / − zoom and 0 fits. A screen reader hears where you are."
    },
    {
      "type": "fixed",
      "text": "Entity table rows and places on the map can be reached with Tab and opened with Enter."
    },
    {
      "type": "changed",
      "text": "The guided tour covers both sample cases: the timeline, rules, graph, related entries and the crew behind Op Lantern, then Claims, Right of reply and Protected sources on Kestrel Dawn, and new cases from templates."
    }
  ]
},
{
  "version": "1.87",
  "name": "Two sample cases",
  "date": "2026-11-26",
  "summary": "The sample data is now two cases that show everything: a cybercrime investigation and a journalism story.",
  "changes": [
    {
      "type": "changed",
      "text": "Op Lantern is the cybercrime and OSINT case: the invoice LNK intrusion, and with the OSINT sample the crew behind it — a refund scam on the same server that served the intrusion's second stage, with its infrastructure, money, accounts, page changes and working hours. The link is shown as a lead with its evidence, not as proof."
    },
    {
      "type": "added",
      "text": "Kestrel Dawn, a journalism case: a harbour fuel contract, a councillor's family shareholding and a tanker that switched off its transponder. Claims weighed against evidence (confirmed, unverified, disputed), right of reply (answered, declined, waiting), archived pages that changed, ship tracking and a company network."
    },
    {
      "type": "added",
      "text": "Example notes: for each case a checklist and a written note, plus two general ones. A Case notes notebook links pages to cases, vault entries and study pages with [[ ]], tags and checklists, so the links panel and page graph have something to show."
    },
    {
      "type": "removed",
      "text": "The Customer portal and Harbour photo CTF sample cases, and the separate Harbourline case. In a workspace that still has them, they are replaced once, after a restore point — and only if nothing of yours was added to them."
    }
  ]
},
{
  "version": "1.86",
  "name": "Cleaner panels",
  "date": "2026-11-26",
  "summary": "Panels fit what is in them, open stories stand out, and Patterns is now Regex.",
  "changes": [
    {
      "type": "changed",
      "text": "Threat Intel: a story panel is as tall as the story instead of running empty to the bottom of the window, and the page behind it is blurred and dimmed so the story reads on its own. Click outside it or press Esc to close; previous / next and J / K still move through the list."
    },
    {
      "type": "changed",
      "text": "Query library, Detections and CTF: the side panel floats, is as tall as its content, and blurs the page behind it."
    },
    {
      "type": "changed",
      "text": "Patterns is now called Regex. The Forensics kit no longer lists a log parser: log parsers are on the Regex page, and old links to the kit's tab still go there."
    },
    {
      "type": "fixed",
      "text": "A small scrollbar showed at the right of the case tabs on Windows at 125% and 150% display scaling, and on other strips that scroll sideways."
    }
  ]
},
{
  "version": "1.85",
  "name": "Real-mouse fixes",
  "date": "2026-11-26",
  "summary": "A sweep of every screen with real mouse timing: slow clicks, holds, drags that leave the window, redraws mid-action.",
  "changes": [
    {
      "type": "fixed",
      "text": "Graph: holding the mouse on a node before dragging it no longer opens the node menu and leaves it behind. The right button opens the menu; a long press still does on a touch screen."
    },
    {
      "type": "fixed",
      "text": "Graph: a node menu now closes when you drag, pan or zoom, when you go to another page, and when the graph is rebuilt, instead of staying on screen pointing at old data."
    },
    {
      "type": "fixed",
      "text": "Graph: hovering a node and then moving straight onto the zoom buttons no longer leaves the whole graph faded."
    },
    {
      "type": "fixed",
      "text": "Graph: with Suggestions or Insights open, the zoom and fit buttons and the time slider were hidden under the panel. They now sit beside it."
    },
    {
      "type": "fixed",
      "text": "Notebook page graph: a press whose release never arrived (the browser took it for a drag) left the view panning whenever the mouse moved over it."
    },
    {
      "type": "fixed",
      "text": "Background redraws (a reminder falling due, another tab saving, monitoring results, archived copies found) now wait until you finish typing and until a click is complete. Before, they could wipe a half-typed note or swallow a click."
    },
    {
      "type": "fixed",
      "text": "Search, the @ list and menus close when you leave the page, including with the browser's Back button."
    }
  ]
},
{
  "version": "1.84",
  "name": "Graph freeze fixed",
  "date": "2026-11-26",
  "summary": "The graph no longer stops responding after you click a node.",
  "changes": [
    {
      "type": "fixed",
      "text": "After clicking a node (or anything else that redrew the page around the graph), the graph could stop taking clicks, drags and zoom until a legend filter was changed. The graph library switched itself off when the graph was put back after a redraw; it now stays live."
    },
    {
      "type": "changed",
      "text": "Two redraws in quick succession no longer rebuild the graph from scratch."
    }
  ]
},
{
  "version": "1.83",
  "name": "Case templates",
  "date": "2026-11-25",
  "summary": "Start a case already set up for the kind of work it is.",
  "changes": [
    {
      "type": "added",
      "text": "New case now starts from a template: Story, Person, Company due diligence, Phishing, Incident, Fraud or scam, Threat actor or Missing person, or Blank. Each brings its own questions, the matching playbooks' steps as open questions, a scope hint, an icon and colour, and opens on the right tab (Story, Graph, Map…)."
    },
    {
      "type": "added",
      "text": "Before creating, untick any playbook or question you don't want."
    },
    {
      "type": "added",
      "text": "Save any case as your own template from the case menu. Only the structure is kept (questions, playbooks, scope, look and starting tab), never evidence, entries or answers. Your templates sit above the built-in ones and can be deleted."
    },
    {
      "type": "changed",
      "text": "Quick new case from Capture still goes straight to the form."
    }
  ]
},
{
  "version": "1.82",
  "name": "SSH keys and decentralised accounts",
  "date": "2026-11-25",
  "summary": "Two new kinds of identifier that tie servers and people together.",
  "changes": [
    {
      "type": "added",
      "text": "SSH keys are found in authorized_keys, known_hosts, auth logs, ssh -v output and Shodan or Censys results. Every form is named by its SHA-256 fingerprint, so a pasted key, a fingerprint in a log and a scanner hit are one key. The details show its type and size, weak or outdated keys, the comment it was made with, and every machine it was seen on."
    },
    {
      "type": "added",
      "text": "Fediverse (@user@server), Matrix (@user:server), Nostr (npub, nprofile and signed events) and Bluesky IDs (did:plc, did:web) are found and checked, with profile links, the PLC directory's handle history, and a note when an account lives on a small or personal server."
    },
    {
      "type": "added",
      "text": "A Nostr private key (nsec) in evidence is flagged as a leaked secret and never kept."
    },
    {
      "type": "added",
      "text": "These count as strong identifiers for personas, and one name across the fediverse, Matrix and other networks shows under Related in the duplicate finder."
    }
  ]
},
{
  "version": "1.81",
  "name": "Damaged files",
  "date": "2026-11-25",
  "summary": "Hostile and broken files are read as far as they can be.",
  "changes": [
    {
      "type": "fixed",
      "text": "In the Lab, a damaged part of a file no longer hides the rest. The part that could not be read is named, and hashes, strings and everything else are still shown."
    },
    {
      "type": "fixed",
      "text": "A cut-off Windows shortcut (.lnk) could stop the file from being read at all. It now shows what is left, including the target."
    }
  ]
},
{
  "version": "1.80",
  "name": "For reporting",
  "date": "2026-11-25",
  "summary": "A Story tab on every case, for journalists.",
  "changes": [
    {
      "type": "added",
      "text": "Claims: each thing the story says as fact, with evidence for and against it and who it is about. “Before you publish” lists what is not ready: fewer than two independent sources, unverified pictures, no right of reply, cited pages with no archived copy."
    },
    {
      "type": "added",
      "text": "Protected sources: a person kept under a pseudonym, their real details encrypted with a passphrase of their own and shown only when you ask. They lock after ten idle minutes or when you leave the tab. Burning a source wipes it from the workspace and from every restore point."
    },
    {
      "type": "added",
      "text": "Right of reply: who was asked to comment, how, the deadline and what they said. Deadlines coming up show on Today."
    },
    {
      "type": "added",
      "text": "Archived pages: save each cited page to the Wayback Machine in one click, and keep the link to the copy."
    }
  ]
},
{
  "version": "1.79",
  "name": "Vehicles, ships and aircraft",
  "date": "2026-11-25",
  "summary": "New identifiers, a lighter offline file, and related entries found for you.",
  "changes": [
    {
      "type": "added",
      "text": "VINs, IMO numbers, MMSIs, aircraft registrations and ICAO addresses are found in evidence. Each is checked and read offline: maker and year from a VIN, flag from an MMSI, and a US registration and its address worked out from each other."
    },
    {
      "type": "added",
      "text": "Vehicle, ship and aircraft entries in the vault, with lookup links (NHTSA, MarineTraffic, ADS-B Exchange, FAA registry)."
    },
    {
      "type": "added",
      "text": "Duplicates finds the same ship or aircraft under different numbers. A new Related tab offers links for one name on several accounts and for look-alike domains, with the reason on each link."
    },
    {
      "type": "changed",
      "text": "The one-file copy is a quarter smaller and opens faster: big data files are packed and unpacked only when needed."
    }
  ]
},
  {
    "version": "1.78",
    "name": "URLs keep their case, one Patterns page",
    "date": "2026-11-25",
    "summary": "Small fixes from daily use.",
    "changes": [
      {
        "type": "changed",
        "text": "URLs keep the case of their path and query, so share links and tokens still work when opened. Only the scheme and host are lowercased. URLs saved earlier get their case back from the record they came from."
      },
      {
        "type": "changed",
        "text": "Patterns: the regex builder and the log parsers are now one page with two tabs."
      },
      {
        "type": "added",
        "text": "The Decoder, Certificates and Cloud guide keep your recent input too, if tool history is on in Settings."
      },
      {
        "type": "added",
        "text": "More save buttons have the ▾ to pick any case or make a new one."
      },
      {
        "type": "added",
        "text": "If something on a page fails, a notice says so and has a “Copy details” button for bug reports."
      },
      {
        "type": "fixed",
        "text": "The graph could stop responding to the mouse after adding from evidence, until you clicked elsewhere. It now keeps working."
      }
    ]
  },
  {
    "version": "1.77",
    "name": "Save to any case",
    "date": "2026-11-24",
    "summary": "Pick where things go, and clear tools in one click.",
    "changes": [
      {
        "type": "added",
        "text": "The ▾ beside a save button lists every case and “New case…”."
      },
      {
        "type": "added",
        "text": "Investigate and Decode tools have Clear. They can also keep your last 10 searches, which is off by default."
      },
      {
        "type": "changed",
        "text": "Look-alikes lists candidates at once. Page hash shows what a saved page loads and where it sends data. Hashes decodes what can be decoded."
      },
      {
        "type": "fixed",
        "text": "Layout fixes in Entities and Settings."
      }
    ]
  },
  {
    "version": "1.76",
    "name": "WinForensicX hand-off",
    "date": "2026-11-24",
    "summary": "Move indicators between OSINTrix and WinForensicX.",
    "changes": [
      {
        "type": "added",
        "text": "Import the STIX file that WinForensicX exports. You can add its indicators to a case as well."
      },
      {
        "type": "added",
        "text": "Export a hunt list that Invoke-WfxHunt -IocFile reads."
      },
      {
        "type": "fixed",
        "text": "A file entry with an MD5 or SHA-1 is filed as that hash, so it joins the same hash found in records."
      }
    ]
  },
  {
    "version": "1.60–1.75",
    "name": "Forensics kit and tradecraft",
    "date": "2026-11-24",
    "releases": 16,
    "summary": "Tools for the files and accounts an investigation turns up.",
    "changes": [
      {
        "type": "added",
        "text": "Forensics kit: documents, web captures, browser profiles, stealer logs, phishing kits, chat exports. Each is read and summarised."
      },
      {
        "type": "added",
        "text": "Wallet trails, now with Solana, from pasted text or files."
      },
      {
        "type": "added",
        "text": "Personas with an OPSEC check and a log, plus onion pages and Web3 identifiers."
      },
      {
        "type": "added",
        "text": "Linked notebook, note reminders, and cases kept in files."
      },
      {
        "type": "changed",
        "text": "A design pass across every screen."
      }
    ]
  },
  {
    "version": "1.40–1.59",
    "name": "Reading evidence like an analyst",
    "date": "2026-11-23",
    "releases": 20,
    "summary": "Better reading of indicators and logs, and room for big cases.",
    "changes": [
      {
        "type": "added",
        "text": "Regex builder, plus masking for anything you share."
      },
      {
        "type": "added",
        "text": "Endpoint evidence, certificates, cloud logs and detection rules, each checked against your cases."
      },
      {
        "type": "added",
        "text": "Case snapshots, saved views and @ links in notes."
      },
      {
        "type": "changed",
        "text": "Large vaults and graphs stay workable."
      }
    ]
  },
  {
    "version": "1.12–1.39",
    "name": "Cases, intel and the engine",
    "date": "2026-11-15",
    "releases": 28,
    "summary": "The core of the workspace.",
    "changes": [
      {
        "type": "added",
        "text": "Threat Intel feeds, the investigation engine, Copilot and graph analysis."
      },
      {
        "type": "added",
        "text": "Certificates, Cloud, the Notebook, media in cases and the detection lab."
      },
      {
        "type": "changed",
        "text": "A new design and a cases board."
      },
      {
        "type": "fixed",
        "text": "Hardened storage and a faster start, so nothing is lost on reload or when space runs low."
      }
    ]
  },
  {
    "version": "0.x–1.11",
    "name": "The beginning",
    "date": "2026-10-08",
    "releases": 13,
    "summary": "ThreatNet and Clew merged into one offline workspace.",
    "changes": [
      {
        "type": "added",
        "text": "Toolbox, timeline-based cases, entity extraction, the graph and the map."
      },
      {
        "type": "added",
        "text": "Playbooks, pivots, exports, the Lab and a CTF area."
      },
      {
        "type": "added",
        "text": "Search across everything, chain of custody and a safety net for your data."
      }
    ]
  }
];
