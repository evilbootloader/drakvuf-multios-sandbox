/* The submission flow, in the browser. Issue #38.
 *
 * Four calls, and the order is the contract -- the same one submit.py walks
 * and is the reference for:
 *
 *   1. POST /api/v1/jobs            reserve a row, get a signed upload ticket
 *   2. POST <upload_url>            straight to the object store, NOT via us
 *   3. POST /api/v1/jobs/<id>/uploaded   admission runs here, server-side
 *   4. redirect to the job view
 *
 * Step 2 bypassing the API is the whole design: the platform never handles
 * sample bytes, because it is the one machine holding every credential. It is
 * also why this is JavaScript at all -- a plain <form> POST cannot do a
 * three-call sequence with a cross-service upload in the middle.
 *
 * An external file rather than inline, so a strict CSP needs no
 * 'unsafe-inline'.
 */

(function () {
    "use strict";

    var form = document.getElementById("submit-form");
    if (!form) { return; }
    var result = document.getElementById("result");

    function say(text, danger) {
        result.innerHTML = "";
        var p = document.createElement("p");
        p.className = danger ? "note danger" : "note";
        // textContent, never innerHTML. Everything below can carry a
        // server-supplied filename or reason, and this file is the one place
        // in the UI that Jinja's autoescaping does not cover.
        p.textContent = text;
        result.appendChild(p);
    }

    /* The honest names for the two rejections that are NORMAL rather than
     * broken. "submission failed" for either of these costs an operator an
     * hour working out which of two unrelated problems they have. */
    var REJECTION = {
        no_workers: "No analysis host has registered. Start sandboxd on Dom0.",
        no_capacity: "No registered host is large enough to run this job.",
        rejected_size: "The stored file did not match the size declared.",
        unreadable: "The uploaded file is empty.",
        not_stored: "Nothing was stored for this job: the object store refused " +
                    "the upload, or it did not finish. A full store refuses " +
                    "every upload; that is for the operator to fix.",
        unsupported_type: "That file type is not analysed on this target.",
        /* Distinct from no_workers on purpose: a host IS here, it just cannot
         * route the sample where you asked. Between choosing the mode and
         * admission running, the host may have stopped offering it. */
        no_egress: "No analysis host offers the network option you chose. " +
                   "It may have been withdrawn since this page loaded — " +
                   "reload and pick again.",
        no_gpu: "No analysis host has a graphics card for analyses any more. " +
                "Submit it again without one."
    };

    /* How often admission is asked for while the server has no place for it:
     * five minutes at the five seconds it names, of the twenty for which the
     * upload is kept waiting. */
    var ADMISSION_TRIES = 60;

    /* A file named .zip or .7z is unpacked in the guest, and one of its files is
     * started: the names are read here (zip.js, sevenzip.js), because the
     * platform never opens a sample. The last choice opens the archive itself,
     * which is all the form could do before 2026-12-26. With more than one file
     * nothing is chosen beforehand: a guess would be an analysis of the wrong
     * one. */
    var archive = document.getElementById("archive-options");
    var members = document.getElementById("archive-files");
    var password = document.getElementById("archive-password");
    var archiveNote = document.getElementById("archive-note");
    var ITSELF = "itself";      // `data-kind`, never a value: a file may be called anything
    var encrypted = false;      // any of its files
    var hidden = false;         // its list of files is encrypted as well, as a 7z's can be
    var reading = 0, typing;

    function chosenMember() {
        var picked = archive.hidden ? null : members.selectedOptions[0];
        return picked && picked.dataset.kind === "file" ? picked.value : null;
    }

    function option(text, value, kind) {
        var o = document.createElement("option");
        o.textContent = text;
        o.value = value;
        o.dataset.kind = kind;
        members.appendChild(o);
        return o;
    }

    function askForPassword() {
        /* All files go to the guest, so one encrypted file is enough */
        password.required = chosenMember() !== null && encrypted;
        document.getElementById("archive-password-row").hidden = !password.required && !hidden;
    }

    async function readArchive() {
        var mine = ++reading;
        var file = form.querySelector('input[type="file"]').files[0];
        var kind = file && /\.(zip|7z)$/i.exec(file.name);
        var files = [], problem = "", locked = false;
        /* Before the wait, so that nothing can be sent until it is listed */
        archive.hidden = !kind;
        members.required = !archive.hidden;
        members.textContent = archiveNote.textContent = "";
        encrypted = false;
        if (kind) {
            try {
                /* Named here, so that a page without them can still send any other file.
                 * By its first bytes, as the analysis host does, and not by its name */
                var reader = await sandboxSevenZip.begins(file) ? sandboxSevenZip : sandboxZip;
                files = await reader.list(file, password.value);
            } catch (err) {
                locked = Boolean(err.password);
                problem = err.message + (locked ? "" : " It can only be sent to be opened as it is.");
            }
            if (mine !== reading) { return; }       // another file or password came meanwhile
        }
        hidden = locked || hidden && files.length > 0;
        encrypted = hidden || files.some(function (f) { return f.encrypted; });
        if (kind) {
            if (locked) {
                option("The files are listed once the password fits", "", "none");
            } else if (files.length > 1) {
                option("Choose the file to start…", "", "none");
            }
            files.forEach(function (f) {
                option(f.name + " (" + f.size.toLocaleString("en") + " bytes)", f.name, "file");
            });
            option("None: open the archive itself, not unpacked", ITSELF, "itself");
            archiveNote.textContent = problem || (files.length === 1 ? "The file is" : "All " + files.length + " files are") +
                " unpacked into the drop folder, with their folders, and the one you choose is started there.";
        }
        askForPassword();
        preview();
    }
    function newFile() {
        password.value = "";
        hidden = false;
        readArchive();
    }
    form.addEventListener("change", function (event) {
        if (event.target.type === "file") { newFile(); }
        if (event.target.type === "file" || event.target.name === "target_os") { hintAtSystem(); }
    });

    /* A Windows program sent to Linux is refused only after its upload. The
     * name often says so before: then the form offers the other system, and
     * leaves the choice where it is. Extensions that mean one system only. */
    var MADE_FOR = {
        windows: /\.(exe|dll|msi|scr|sys|bat|cmd|ps1|vbs|vbe|wsf|hta|lnk)$/i,
        android: /\.apk$/i,
        ubuntu: /\.(elf|so|sh|deb|appimage|x86|x86_64)$/i
    };
    function hintAtSystem() {
        var hint = document.getElementById("os-hint");
        var file = form.querySelector('input[type="file"]').files[0];
        var chosen = form.querySelector('input[name="target_os"]:checked');
        if (!hint || !chosen) { return; }
        var other = file && Object.keys(MADE_FOR).filter(function (os) { return MADE_FOR[os].test(file.name); })[0];
        var radio = other && other !== chosen.value && form.querySelector('input[name="target_os"][value="' + other + '"]');
        hint.hidden = !radio;
        hint.textContent = "";
        if (!radio) { return; }
        hint.append("By its name this file is for " + other + ", and " + chosen.value + " is chosen. ");
        var button = document.createElement("button");
        button.type = "button";
        button.textContent = "Use " + other;
        /* click(), so that htmx loads that system's options as for any click */
        button.addEventListener("click", function () { radio.click(); });
        hint.appendChild(button);
    }
    members.addEventListener("change", askForPassword);
    password.addEventListener("input", function () {
        clearTimeout(typing);
        if (hidden) { typing = setTimeout(readArchive, 300); }
    });
    newFile();      // a reloaded page may come with its file still chosen
    hintAtSystem();

    /* "Runs as <path> <arguments>": what the guest will be asked to run,
     * redrawn as the form changes. Display only -- the host builds the real
     * path from the location's key -- and textContent only, because the file
     * name and the arguments are the submitter's text. Listening on the form
     * and on htmx's settle keeps it right after the Execution block is
     * swapped for another guest. */
    function preview() {
        var box = document.getElementById("launch-options");
        var out = box && box.querySelector("[data-launch-preview]");
        if (!out) { return; }
        var sep = box.dataset.sep;
        var chosen = box.querySelector("[data-launch-location]");
        var base = chosen && chosen.selectedOptions[0]
            ? chosen.selectedOptions[0].dataset.path : "";
        var parts = [base];
        var subdir = box.querySelector("[data-launch-subdir]");
        if (subdir) {
            subdir.value.split(/[\\/]/).forEach(function (p) {
                if (p.trim()) { parts.push(p.trim()); }
            });
        }
        var picked = form.querySelector('input[type="file"]').files[0];
        var member = chosenMember();
        parts = parts.concat(member ? member.split("/") : [picked ? picked.name : "<file name>"]);
        var args = box.querySelector("[data-launch-arguments]");
        var command = box.querySelector("[data-launch-command]");
        var line = command ? command.value.trim() : "";
        /* One of the two: the command replaces the start the arguments go to */
        if (args) { args.disabled = line !== ""; }
        var tail = args && args.value.trim() ? " " + args.value.trim() : "";
        out.textContent = line ? line.split("{sample}").join('"' + parts.join(sep) + '"') : parts.join(sep) + tail;
        /* These two start in the sample's folder, everything else where the
         * guest's own shell starts it */
        var folder = box.querySelector("[data-launch-folder]");
        if (folder) {
            folder.hidden = !line && !member;
            folder.querySelector("code").textContent = parts.slice(0, -1).join(sep);
        }
    }
    form.addEventListener("input", preview);
    form.addEventListener("change", preview);
    document.body.addEventListener("htmx:afterSettle", preview);

    form.addEventListener("submit", async function (event) {
        event.preventDefault();

        var file = form.querySelector('input[type="file"]').files[0];
        var targetOs = form.querySelector('input[name="target_os"]:checked').value;
        var checked_plugins = Array();
        form.querySelectorAll('input[name="plugins"]:checked').forEach((element) => checked_plugins.push(element.value));
        var timeout = form.querySelector('input[name="timeout"]').value;
        var disable_sysret = form.querySelector('input[name="disable_sysret"]:checked') != null;
        if (!file) { say("Choose a file first.", true); return; }

        var button = form.querySelector('button[type="submit"]');
        button.disabled = true;

        try {
            /* The egress choice carries BOTH the exit name and its mode, and
             * the mode comes from the radio's data attribute rather than from
             * a second control. One selection, so the two cannot disagree --
             * a form that let them drift would let a submitter pair a real
             * exit name with a different mode, and the mode is what the report
             * says happened. */
            var egress = form.querySelector('input[name="egress"]:checked');
            var payload = {
                target_os: targetOs,
                filename: file.name,
                size_bytes: file.size,
                plugins: checked_plugins,
                timeout: timeout,
                disable_sysret: disable_sysret
            };
            /* Where to drop it and what to pass it (launch.py). The location
             * is the select's KEY, never the path shown beside it; empty
             * text fields are not sent, so "nothing chosen" has one spelling.
             * The server checks all three again. */
            var dropLocation = form.querySelector('select[name="drop_location"]');
            var dropSubdir = form.querySelector('input[name="drop_subdir"]');
            var args = form.querySelector('input[name="arguments"]');
            if (dropLocation) { payload.drop_location = dropLocation.value; }
            if (dropSubdir && dropSubdir.value.trim()) {
                payload.drop_subdir = dropSubdir.value;
            }
            var command = form.querySelector('input[name="launch_command"]');
            if (command && command.value.trim()) {
                payload.launch_command = command.value;
            } else if (args && args.value.trim()) {
                payload.arguments = args.value;
            }
            var runAs = form.querySelector('select[name="run_as"]');
            if (runAs) { payload.run_as = runAs.value; }
            var member = chosenMember();
            if (member !== null) {
                payload.archive_member = member;
                if (encrypted) { payload.archive_password = password.value; }
            }
            /* Only on the form of a guest that can have it, so its absence is
             * not an unticked box: nothing is sent and the default applies. */
            if (form.querySelector('input[name="use_gpu"]:checked')) {
                payload.use_gpu = true;
            }
            if (egress) {
                payload.egress_mode = egress.dataset.mode;
                /* `offline` names no exit; sending one is a 422 by design,
                 * because a row saying both would contradict itself. */
                if (egress.dataset.mode !== "offline") {
                    payload.egress_exit = egress.value;
                }
            }

            say("Reserving a job…");
            var created = await post("/api/v1/jobs", payload);

            /* Fields BEFORE the file part: S3 stops reading at the file, so a
             * policy field after it is never seen. FormData preserves append
             * order, which is what makes this work. */
            say("Uploading " + file.name + "…");
            var body = new FormData();
            Object.keys(created.upload_fields).forEach(function (k) {
                body.append(k, created.upload_fields[k]);
            });
            body.append("file", file);

            var up;
            try {
                up = await fetch(created.upload_url, { method: "POST", body: body });
            } catch (netErr) {
                /* A cross-origin block surfaces here as a bare "Failed to
                 * fetch" with no detail -- the browser withholds it on
                 * purpose. The upload is same-origin when the page is opened
                 * at the address uploads are signed for; it is not when the
                 * page came from the API's own port or by another name. Say
                 * where to go, because "Failed to fetch" sends people looking
                 * at the wrong layer for an afternoon. */
                var target = new URL(created.upload_url).origin;
                throw new Error(
                    "Could not reach the object store at " + target + ". " +
                    (target === window.location.origin
                        ? "It did not respond."
                        : "It is on a different origin to this page, so the " +
                          "browser blocked the upload. Open the platform at " +
                          target + " and submit from there."));
            }
            if (!up.ok && up.status !== 204) {
                /* The store says why in its XML, a full store included; the
                 * reason used to be dropped and the size policy blamed. */
                var why = /<Message>([^<]*)/.exec(await up.text().catch(function () { return ""; }));
                throw new Error(/quota/i.test(why && why[1])
                    ? "The object store is full, so nothing was stored. The " +
                      "operator has to make room; the file is not the problem."
                    : up.status === 429
                    ? "Too many uploads from this address are under way. Submit again when one has ended."
                    : "The object store refused the upload (" + up.status + ")" +
                      (why ? ": " + why[1].slice(0, 300) : "."));
            }

            say("Admitting…");
            var job = await admit("/api/v1/jobs/" + created.job_id + "/uploaded");

            if (job.state === "rejected") {
                say(REJECTION[job.failure_reason] || ("Rejected: " + job.failure_reason), true);
                button.disabled = false;
                return;
            }
            window.location = "/ui/jobs/" + created.job_id;
        } catch (err) {
            say(err.message || String(err), true);
            button.disabled = false;
        }
    });

    /* Admission reads the whole sample, so the server does few at a time and
     * past that answers 429 or 503 with Retry-After: the file is stored and
     * the job as it was. Asked again from here, because pressing Submit again
     * would upload the file a second time, as another job. */
    async function admit(url) {
        for (var asked = 1; ; asked++) {
            try {
                return await post(url, null);
            } catch (err) {
                if (!err.retryAfter || asked >= ADMISSION_TRIES) { throw err; }
                say("Uploaded. Waiting to be admitted: " + err.message);
                await new Promise(function (r) { setTimeout(r, err.retryAfter * 1000); });
            }
        }
    }

    async function post(url, payload) {
        /* X-Sandbox-Request on EVERY call, including the one with no body.
         *
         * `/uploaded` used to be sent with no headers at all, which makes it a
         * CORS-*simple* request -- no preflight, so a cross-site page could
         * issue it and the browser would attach whatever credential its cookie
         * rules allowed. The JSON content type on the other call happened to
         * force a preflight and happened to protect it; that is a property of
         * one call rather than a rule, and `sandbox_platform/csrf.py` is where
         * the rule now lives. The server requires this on every unsafe method.
         */
        var init = {
            method: "POST",
            credentials: "same-origin",
            headers: { "X-Sandbox-Request": "1" }
        };
        if (payload !== null) {
            init.headers["Content-Type"] = "application/json";
            init.body = JSON.stringify(payload);
        }
        var r = await fetch(url, init);
        var data = await r.json().catch(function () { return {}; });
        if (!r.ok) {
            /* FastAPI validation errors arrive as a list of objects; a
             * refused filename lands here, and the reason is worth showing
             * verbatim rather than flattening to "invalid". */
            var detail = data.detail;
            if (Array.isArray(detail)) {
                detail = detail.map(function (d) { return d.msg; }).join("; ");
            }
            var refusal = new Error(detail || (r.status + " " + r.statusText));
            if (r.status === 429 || r.status === 503) {
                /* Seconds, or 0 for a refusal that asking again does not change */
                refusal.retryAfter = Math.min(Number(r.headers.get("Retry-After")) || 0, 60);
            }
            throw refusal;
        }
        return data;
    }
}());