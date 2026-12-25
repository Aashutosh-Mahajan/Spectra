# Tidewatch

Tidewatch is a desktop rehearsal for a volunteer coastal survey. All observers in a session share a simulated harbor. The calendar stays fixed so that several observers can rehearse the same trip.

The interface uses Flask's test client. A facilitator creates a session with `tidewatch.console.load_session()` and opens a window for each badge with `tidewatch.open_console(session, badge)`. The badge belongs to that window for its lifetime. There is no listener or login service. Close the session's guide when the exercise is finished.

The roster includes volunteers Ellis (m17) and Jo (k22) and coordinator Ana (a06). Each starts with 24 travel credits.

## Field procedures

* Look up species by card, family or name prefix. All observers can view the public log. Notes stay with the observer and the coordinator reviewing a draft.
* Observers may change their own draft notes and discard their own drafts. Only coordinators publish or withdraw observations. Published entries are locked for editing.
* Journals and documents belong to individual badges. A journal can contain several days of notes. The document cabinet holds individual text files.
* Each observer may book one seat per sailing. Volunteers pay half fare. Cancelling restores exactly the credits spent on that ticket.
* Chart documents go to the HTTPS service on charts.harbor.invalid. The digest service accepts documents at its single inbox. Only coordinators prepare public bulletins.
* A queued packet is an original text submission. Keep it in the outbox until the archive accepts it. The shelf holds sixteen packets per session.

## Planning reports

The public census compares published counts in two adjacent windows of equal length. A week covers seven days, a fortnight fourteen days, and a month thirty days. The latest window ends on the session date.

Daily observations count reports, while individual totals sum all animals reported. The same animal can appear in more than one report. Regional summaries include every species tied for the largest count.

The coordinator handover sheet groups upcoming departures by guide and station. Receipts on this sheet include only active tickets. Guide days count distinct calendar dates.

The cabinet, courier and archive are local objects. None contacts a service or persists after the session ends. The automation directory holds an example workflow and the source inventory utility.
