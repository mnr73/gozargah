# Traffic Monitor

A live list of the connections that went through Gozargah: the program, the destination, the port, the bytes sent and
received, the route (Proxy, Direct or Block) and the rule that decided it.

## Filters and search

The badges at the top filter by route and show how many connections are in each. Search matches the program, the
domain, the IP, the port, the protocol, the rule id and the PID. Press **/** to jump to the search box. **Group by
application** collapses the list into one section per program. **Pause** freezes the list; **Clear** removes finished
connections.

## Click a connection

A side panel opens with the full story:

- **Why**: the chain *program → rule → route → destination*, and the steps the engine took.
- **Make a rule** from it. Choose what the rule matches (the application, the domain, the domain and its
  sub-domains, the IP, the port, the protocol); a sentence shows exactly what you are about to create and warns when
  it is very broad. Then **Proxy**, **Direct** or **Block**. **Undo** is offered right after.
- **Never capture this program** adds it to the bypass list (use it for the proxy program itself).
- **Hide from this list** (below).
- Copy the IP, the domain, or the whole record as JSON.

## Connections that are not working

A row turns **yellow** when it looks like it will not connect with the rule it has now, and the filter **Not working**
lists only those. Two things count:

- **Could not connect**: Gozargah itself could not open the connection (refused, timed out, the proxy is gone).
- **No reply**: a TCP connection that **sent something and got nothing back for 3 seconds**. The note under the route
  says how long it has waited, and keeps counting while the connection is open.

Click a yellow row: the panel starts with a note that says what happened and which route to try next (another proxy, or
direct if it went through one; a proxy if it went direct), and the rule builder is right below it, so one click makes the
rule. The row goes back to normal by itself if the answer arrives later.

What is **not** marked, on purpose:

- connections a rule **blocks** (they already have their red badge);
- **UDP**: QUIC with no answer is normal, the browser simply falls back to TCP;
- a connection that **sent nothing** (idle, or a protocol where the server speaks first);
- anything under **3 seconds**: programs open and drop slow connections on their own within about a second, and
  marking those would paint a fifth of the list yellow for nothing.

This is a hint from the byte counts and the time, not a proof that the site is down. A very slow server also shows up
here until it answers.

## Hide noisy connections

When one program (often the proxy core, `sing-box`) fills the list, hide it:

1. Click one of its connections.
2. Under **Hide from this list**, choose **Application sing-box**, **Domain \*.example.com**, **Only a.example.com** or
   **IP**.

A **Hidden N** badge appears next to the route badges. Click it to see the rules and **Show** one or **Show all**.

Hiding only changes what is drawn. The connections are still captured, still follow your rules and are still in the
daemon. The counts in the other badges and the footer ("· 27 hidden") leave hidden connections out. The hide rules are
saved in this browser or window, so each one has its own.
