# Process context for file, network, and DNS rules

Rules on file, network, and DNS events could name the acting process only by `Image`, `ProcessId`, and `User`.
A link to `~/.ssh` made by a person and one made under `npm install` looked the same.
The process cache already held the difference, but only alerts received it.

## Decision

Expose the command line, working directory, parent, grandparent, ancestor images, and login of the acting process to rules on these events.
The values stay in the event's `process_context` and are read through the existing Sigma names.
Ancestors are saved when a process starts, so they are present however long ago they exited; see [process ancestry](process-ancestry.md).

The context is attached in the dispatcher, before capture and detection, when either applies:

- A loaded rule for the event's logsource reads one of these fields, directly, through a filter, or through `fieldref`.
  A correlation that groups by or counts one of them requires it for every event of the three kinds.
- The event is being recorded.
  A recording is replayed against rules that are unknown when it is made, so it must hold what they could read.

Keyword searches skip these values.
Otherwise a keyword rule would match or not depending on which other rules are loaded.

Image load, registry, and other events are not covered yet.
On image loads, `OriginalFileName` and the other version fields describe the loaded file, so they must not fall back to the process.
