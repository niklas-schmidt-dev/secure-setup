package remote

// waitSystemctl is shell that waits until systemd answers systemctl, and
// fails the step after a minute without an answer. It goes after everything
// that installs packages and before the server is looked at.
//
// An update of systemd or libc makes PID 1 re-execute itself. The packages ask
// for that with a signal and do not wait for it, so it can still be going on
// when the package manager is done. Until PID 1 has opened its socket again,
// every systemctl call fails with "Connection refused", which a script cannot
// tell from "this unit is not active": the run then stops halfway, or goes on
// with a wrong picture of the server. One answer is enough: on Ubuntu 26.04,
// none of 77 re-executions refused systemctl again after the first answer.
const waitSystemctl = `if [ -d /run/systemd/system ]; then
	ss_tries=0
	until ss_err=$(systemctl show -p Version 2>&1 >/dev/null); do
		ss_tries=$((ss_tries + 1))
		if [ "$ss_tries" -ge 60 ]; then echo "systemd does not answer systemctl: $ss_err" >&2; exit 1; fi
		sleep 1
	done
fi
`
