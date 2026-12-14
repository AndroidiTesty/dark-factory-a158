"""Stage-4 state: everything as timelines ordered by moment (day, then acceptance order).

Every accepted request that changes state gets the next sequence number `seq`. A moment is
`(day, seq)`. What a deployment runs at a moment is its last scan up to it; what an advisory
covers is its last revision (publication or amendment) up to it, nothing after its
withdrawal. An exposure runs while both say so; its `opened_day` is the day of the first
moment of the run.

Three kinds of reads:
- now: the incremental live state (`exposures`, indexes, summary buckets), kept equal to
  the timeline answer by re-working the affected (deployment, advisory) pairs on each event;
- `as_of` / `known`: worked out from the timelines for the requested view, a view being a
  day `d` and a cut `cut`: only requests with `seq < cut` count (all of them when reading
  now; with `known`, those accepted before the first request dated after `known`);
- summaries of a past view: the live buckets kept at the end of each day, adjusted for the
  few late scans and late exploit flags that changed that day afterwards.
"""
from __future__ import annotations

import bisect
import heapq

INF = float("inf")


class State4:
    """Mixin with the stage-4 timelines; `core.State` supplies validation helpers."""

    # ---------------------------------------------------------------- set up
    def _init_timelines(self) -> None:
        self.seq = 0
        self.raises: list = []        # [(new highest day, seq)] when the highest day rose
        self.adv_hist: dict = {}      # aid -> [(day, seq, range keys, severity)]
        self.adv_gone: dict = {}      # aid -> (day, seq) of its withdrawal
        self.adv_flag: dict = {}      # aid -> (seq, exploited_day)
        self.dep_scans: dict = {}     # did -> [scan] sorted by (day, seq)
        self.crit_hist: dict = {}     # did -> [(day, seq, criticality, windows)]
        self.accepts: dict = {}       # (did, aid) -> [(from, until, seq)]
        self.expiry: list = []        # heap of (until, did, aid) of acceptances
        self.acc = [0, 0]             # live accepted exposures: [open, exploited]
        self.snap_days: list = []     # days whose end-of-day live buckets are kept
        self.snaps: list = []         # [(buckets, accepted counts, seq at the end of that day)]
        self.floor = 0                # as_of floor after a stage-1/2 import
        self.known_floor = 0          # scans and `known` floor after an earlier stage's import
        self.view_cache: dict = {}

    # ---------------------------------------------------------------- cuts and views
    def cut_of(self, known) -> float:
        """The first seq that does not count when reading as known at the end of `known`."""
        if known is None:
            return INF
        i = bisect.bisect_right([d for d, _ in self.raises], known)
        return self.raises[i][1] if i < len(self.raises) else INF

    def severity_at(self, aid: str, d, cut=INF) -> int:
        sev = None
        for day, seq, _, s in self.adv_hist[aid]:
            if day <= d and seq < cut:
                sev = s
        if sev is None:           # read before publication: its first severity
            sev = self.adv_hist[aid][0][3]
        return sev

    def exploited_at(self, aid: str, d, cut=INF) -> bool:
        flag = self.adv_flag.get(aid)
        return flag is not None and flag[0] < cut and flag[1] <= d

    def accepted_until_at(self, did: str, aid: str, d, cut=INF):
        best = None
        for start, until, seq in self.accepts.get((did, aid), ()):
            if seq < cut and start <= d <= until and (best is None or until > best):
                best = until
        return best

    def crit_at(self, did: str, d, cut=INF):
        crit = windows = None
        for day, seq, c, w in self.crit_hist[did]:
            if day <= d and seq < cut:
                crit, windows = c, w
        return crit, windows

    def scans_at(self, did: str, d, cut=INF) -> list:
        return [s for s in self.dep_scans[did] if s["day"] <= d and s["seq"] < cut]

    def via_of(self, scan: dict) -> dict:
        got = scan.get("via")
        if got is None:
            got = scan["via"] = self.compute_via_for(scan["packages"])
        return got

    @staticmethod
    def timeline(scans: list, pk: str) -> list:
        """The moments at which what the scans say `pk` runs changes: [(day, seq, key)]
        (key None: not run). Moments that repeat the version before change nothing."""
        out, prev = [], ()
        for s in scans:
            k = s["keys"].get(pk)
            if k != prev:
                out.append((s["day"], s["seq"], k))
                prev = k
        return out

    def eval_tl(self, aid: str, tl: list, d, cut=INF):
        """The `opened_day` of the exposure to `aid` of a deployment whose version timeline
        of the advisory's package, in view, is `tl`, if it holds at the end of view day `d`;
        else None."""
        hist = self.adv_hist[aid]
        if hist[0][0] > d or hist[0][1] >= cut or not tl or tl[-1][2] is None:
            return None
        points = [(day, seq, 0, k) for day, seq, k in tl]
        points += [(r[0], r[1], 1, r[2]) for r in hist if r[0] <= d and r[1] < cut]
        gone = self.adv_gone.get(aid)
        if gone is not None and gone[0] <= d and gone[1] < cut:
            points.append((gone[0], gone[1], 2, None))
        points.sort(key=lambda p: (p[0], p[1]))
        ranges, v, active, start = None, None, False, None
        inside = self._inside
        for day, _, kind, what in points:
            if kind == 0:
                v = what
            elif kind == 1:
                ranges, active = what, True
            else:
                active = False
            if active and v is not None and inside(v, ranges):
                if start is None:
                    start = day
            else:
                start = None
        return start

    def eval_pair(self, aid: str, scans: list, d, cut=INF):
        """(opened_day, last scan) of the exposure of the deployment whose scans in view are
        `scans` to `aid` holding at the end of view day `d`, or None."""
        if not scans:
            return None
        start = self.eval_tl(aid, self.timeline(scans, self.adv_pk[aid]), d, cut)
        return None if start is None else (start, scans[-1])

    def rows_of(self, did: str, d, cut=INF, eco=None, only=None) -> list:
        """The exposures of `did` in view (d, cut), sorted by advisory id: [(aid, row)]."""
        scans = self.scans_at(did, d, cut)
        if not scans:
            return []
        last = scans[-1]
        out = []
        for pk in last["packages"]:
            if eco is not None and not pk.startswith(eco):
                continue
            tl = None
            for aid in self.adv_by_pkg.get(pk, ()):
                if only is not None and aid not in only:
                    continue
                if tl is None:
                    tl = self.timeline(scans, pk)
                start = self.eval_tl(aid, tl, d, cut)
                if start is not None:
                    out.append((aid, self.row(did, aid, start, last, d, cut)))
        out.sort(key=lambda r: r[0])
        return out

    def row(self, did, aid, opened, scan, d, cut=INF) -> dict:
        pk = self.adv_pk[aid]
        from .core import eco_of, fix_by_delta, name_of  # pylint: disable=import-outside-toplevel
        due = opened + fix_by_delta(self.severity_at(aid, d, cut))
        until = self.accepted_until_at(did, aid, d, cut)
        return {"deployment_id": did, "advisory_id": aid, "ecosystem": eco_of(pk),
                "package": name_of(pk), "version": scan["packages"][pk],
                "via": list(self.via_of(scan).get(pk, ())), "opened_day": opened,
                "fix_by": due, "exploited": self.exploited_at(aid, d, cut),
                "overdue": until is None and d > due, "accepted_until": until}

    # ---------------------------------------------------------------- past summaries
    def summary_at(self, d: int, cut=INF) -> tuple:
        """(buckets, accepted counts) of view (d, cut) for d below the highest day."""
        ckey = (d, cut)
        final = cut < INF or d < self.day - 14 or d < self.known_floor
        hit = self.view_cache.get(ckey)
        if hit is not None and (final or hit[0] == self.seq):
            return hit[1]
        i = bisect.bisect_right(self.snap_days, d) - 1
        buckets, acc, end_seq = self.snaps[i]      # end_seq: the cut of that day's end
        buckets = {f: list(b) for f, b in buckets.items()}
        acc = list(acc)
        # what was accepted after day d ended and before the cut, yet tells about day d
        late_deps, late_advs = set(), set()
        for ev_seq, kind, ident, day in self.late_log:
            if end_seq <= ev_seq < cut and day <= d:
                (late_deps if kind == "scan" else late_advs).add(ident)
        for did in sorted(late_deps):
            self._shift(buckets, acc, did, d, end_seq, cut, late_advs)
        if late_advs:
            for did in self.sorted_deps():
                if did not in late_deps:
                    self._shift(buckets, acc, did, d, end_seq, cut, late_advs, only=True)
        result = (buckets, acc)
        self.view_cache[ckey] = (self.seq, result)
        return result

    def _shift(self, buckets, acc, did, d, old_cut, new_cut, advs, only=False) -> None:
        """Move one deployment's share of day `d`'s buckets from view (d, old_cut) to view
        (d, new_cut). Packages whose version timeline is the same in both views, and none of
        whose advisories was flagged in between, keep their share."""
        from .core import fix_by_delta  # pylint: disable=import-outside-toplevel
        old_scans = self.scans_at(did, d, old_cut)
        new_scans = self.scans_at(did, d, new_cut)
        pks = set()
        for scans in (old_scans, new_scans):
            if scans:
                pks.update(scans[-1]["packages"])
        for sign, scans, cut in ((-1, old_scans, old_cut), (1, new_scans, new_cut)):
            if not scans:
                continue
            crit = self.crit_at(did, d, cut)[0]
            for pk in pks:
                aids = [a for a in self.adv_by_pkg.get(pk, ()) if not only or a in advs]
                if not aids:
                    continue
                if not only:
                    same = self.timeline(old_scans, pk) == self.timeline(new_scans, pk)
                    if same and not any(a in advs for a in aids):
                        continue
                    if same:
                        aids = [a for a in aids if a in advs]
                tl = self.timeline(scans, pk)
                for aid in aids:
                    start = self.eval_tl(aid, tl, d, cut)
                    if start is None:
                        continue
                    sev = self.severity_at(aid, d, cut)
                    exploited = self.exploited_at(aid, d, cut)
                    if self.accepted_until_at(did, aid, d, cut) is not None:
                        acc[0] += sign
                        acc[1] += sign if exploited else 0
                        continue
                    fix_by = start + fix_by_delta(sev)
                    b = buckets.get(fix_by)
                    if b is None:
                        b = buckets[fix_by] = [0, 0, 0, 0]
                    b[0] += sign
                    if exploited:
                        b[1] += sign
                        b[3] += sign * crit * sev
                    else:
                        b[2] += sign * crit * sev

    def _add_rows(self, buckets, acc, did, d, cut, sign, only) -> None:
        crit = self.crit_at(did, d, cut)[0]
        for aid, r in self.rows_of(did, d, cut, only=only):
            if r["accepted_until"] is not None:
                acc[0] += sign
                acc[1] += sign if r["exploited"] else 0
                continue
            b = buckets.get(r["fix_by"])
            if b is None:
                b = buckets[r["fix_by"]] = [0, 0, 0, 0]
            base = crit * self.severity_at(aid, d, cut)
            b[0] += sign
            if r["exploited"]:
                b[1] += sign
                b[3] += sign * base
            else:
                b[2] += sign * base

    # ---------------------------------------------------------------- live upkeep
    def _agg_add(self, key: tuple, sign: int) -> None:
        e = self.exposures[key]
        if sign > 0:
            did, aid = key
            adv = self.advisories[aid]
            e["_agg"] = (e["fix_by"], e["accepted_until"] is not None,
                         adv["exploited_day"] is not None,
                         self.deployments[did]["criticality"] * adv["severity"])
        fix_by, accepted, exploited, base = e["_agg"]
        if accepted:
            self.acc[0] += sign
            self.acc[1] += sign if exploited else 0
            return
        b = self.agg.get(fix_by)
        if b is None:
            b = self.agg[fix_by] = [0, 0, 0, 0]
        b[0] += sign
        if exploited:
            b[1] += sign
            b[3] += sign * base
        else:
            b[2] += sign * base
        if b[0] == 0 and b[1] == 0 and b[2] == 0 and b[3] == 0:
            del self.agg[fix_by]

    def refresh(self, did: str, aid: str, tls: dict | None = None) -> None:
        """Make the live exposure of (did, aid) what the timelines say now. `tls`: version
        timelines of the deployment already worked out, by package."""
        from .core import fix_by_delta  # pylint: disable=import-outside-toplevel
        key = (did, aid)
        scans = self.dep_scans[did]
        pk = self.adv_pk[aid]
        opened = None
        if scans:
            tl = tls.get(pk) if tls is not None else None
            if tl is None:
                tl = self.timeline(scans, pk)
                if tls is not None:
                    tls[pk] = tl
            opened = self.eval_tl(aid, tl, INF)
        if opened is None:
            self._close(key)
            return
        scan = scans[-1]
        fields = {"package": pk, "version": scan["packages"][pk], "opened_day": opened,
                  "via": tuple(self.via_of(scan).get(pk, ())),
                  "fix_by": opened + fix_by_delta(self.advisories[aid]["severity"]),
                  "accepted_until": self.accepted_until_at(did, aid, self.day)}
        e = self.exposures.get(key)
        if e is not None:
            self._agg_add(key, -1)
            old_fix = e["fix_by"]
            e.update(fields)
            if old_fix != e["fix_by"]:
                self.pair_fix[(did, pk)][aid] = e["fix_by"]
            self._agg_add(key, 1)
            return
        self.exposures[key] = dict(fields)
        self.pair_fix.setdefault((did, pk), {})[aid] = fields["fix_by"]
        self.by_dep[did].add(aid)
        self._dep_sorted.pop(did, None)
        self.by_adv.setdefault(aid, set()).add(did)
        self._agg_add(key, 1)

    def reagg(self, key: tuple) -> None:
        """Re-bucket a live exposure after its criticality, flag or acceptance changed."""
        if key in self.exposures:
            e = self.exposures[key]
            self._agg_add(key, -1)
            e["accepted_until"] = self.accepted_until_at(key[0], key[1], self.day)
            self._agg_add(key, 1)

    def advance(self, new_day: int) -> None:
        """The highest accepted day rises to `new_day`: keep the summary buckets as they
        stand at the end of the day left behind, and at each later day on which an
        acceptance runs out before `new_day` (nothing else changes on days without
        requests, so the days between share a copy, however far the day jumps)."""
        self._snap(self.day)
        while self.expiry and self.expiry[0][0] < new_day:
            t = self.expiry[0][0] + 1          # the first day it no longer covers
            self.day = t
            while self.expiry and self.expiry[0][0] < t:
                _, did, aid = heapq.heappop(self.expiry)
                self.reagg((did, aid))
            if t < new_day:
                self._snap(t)
        self.day = new_day

    def _snap(self, d: int) -> None:
        self.snap_days.append(d)
        self.snaps.append(({f: list(b) for f, b in self.agg.items()}, list(self.acc),
                           self.seq + 1))
