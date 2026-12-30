/* Signing out. Issue #38, DRAFT-061 decision 3.
 *
 * An external file rather than an inline handler, for the reason login.js
 * gives: inline script is what forces a CSP to carry 'unsafe-inline', and that
 * concession applies to the whole document rather than to the one line that
 * wanted it.
 *
 * Fetch rather than a form POST for the other reason login.js gives:
 * `routers/auth.py` defends CSRF by requiring the X-Sandbox-Request header,
 * which is a complete defence only while this application has no ordinary form
 * POSTs. A cross-site form cannot set a header; a cross-site fetch that tries
 * is stopped by the absent CORS middleware.
 */

(function () {
    "use strict";

    /* Absent on /ui/login, which shares this masthead. base.html renders
     * neither the button nor this script there -- offering "sign out" to
     * someone who is not signed in is a control that can only look broken --
     * so this guard is the second line rather than the first. */
    /* Reports that htmx kept here until 2026-12-29 (base.html turns it off).
     * On every signed-in page, not only at the press: most sessions just end. */
    try { localStorage.removeItem("htmx-history-cache"); } catch (e) { /* storage is off */ }

    var btn = document.getElementById("sign-out");
    if (!btn) { return; }

    btn.addEventListener("click", async function () {
        var failed = document.getElementById("sign-out-failed"), done = false;
        btn.disabled = true;
        failed.hidden = true;
        try {
            /* 204 whether or not there was a session, and nothing else when it
             * worked. The route clears both cookies and ends every session of
             * the owner.
             *
             * Below /refresh because that is the only place the browser sends
             * the refresh cookie to, and after an hour on one page it is the
             * only cookie left that says whose sessions to end. */
            done = (await fetch("/api/v1/auth/refresh/logout", {
                method: "POST",
                headers: { "X-Sandbox-Request": "1" }
            })).status === 204;
        } catch (e) { /* no answer: not done */ }
        if (done) {
            window.location.assign("/ui/login");
            return;
        }
        /* The session is still there, for whoever sits here next, and the
         * sign-in page would look as if it were not. So the user stays, is
         * told, and can press again. */
        btn.disabled = false;
        failed.hidden = false;
    });
}());