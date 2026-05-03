# Software Security Project

This repository holds my solution for the Software Security project at Instituto Superior Técnico. Its goal was to build a python tool capable of finding vulnerabilities in JavaScript program slices, originating from users' inputs.

Given a set of known patterns, the static analysis tool should be able to identify data and information flow violations that are not protected in a program slice. Each pattern describes the following information:

- **vulnerability**: identifies the name of the vulnerability;
- **source**: identifies a list of names of variables/functions that are considered as sources for the vulnerability (values controlled or influenced by a possibly malicious user);
- **sanitizers**: identifies a list of names of functions that are capable of sanitizing values that were tainted by any element of the list of sources;
- **sinks**: identifies a list of names of variables/functions that should not be tainted by any element of the list of sources;
- **implicit**: boolean value that indicates if implicit flows should be taken into account.

For a given program slice, this tool outputs all data flows from a source to a sensitive sink while identifying all sanitized flows and if there are any unsanitized flows. The tool should also take implicit flows into account if the **implicit** variable is true. An implicit flow is present if a value that reaches a sink is not determined directly by a source (through assignment) but depends on the value of a source. For example, the program slice below contains an implicit flow since the value of **sink** depends on the value of **source**, although the value assigned to **sink** is not directly controlled by the attacker.

```
if source > 0:
  sink = 0
else:
  sink = 1

```

## How to run the tool

Use the following below to run the tool, where &lt;slice&gt; specifies a well-formed JavaScript program slice to be analysed and &lt;pattern&gt; specifies a json file with the patterns of the vulnerabilites the tool will try to find. Examples of slices and patterns can be found in the [slices](./slices) folder.

`python ./js_analyser.py <slice> <pattern>`

NOTE: by default any non-instantiated variable that appears in the slice is considered as an entry point to all vulnerabilities being considered in <pattern>.
