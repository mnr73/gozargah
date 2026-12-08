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

## Hide noisy connections

When one program (often the proxy core, `sing-box`) fills the list, hide it:

1. Click one of its connections.
2. Under **Hide from this list**, choose **Application sing-box**, **Domain \*.example.com**, **Only a.example.com** or
   **IP**.

A **Hidden N** badge appears next to the route badges. Click it to see the rules and **Show** one or **Show all**.

Hiding only changes what is drawn. The connections are still captured, still follow your rules and are still in the
daemon. The counts in the other badges and the footer ("· 27 hidden") leave hidden connections out. The hide rules are
saved in this browser or window, so each one has its own.
