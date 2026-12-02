# Fork status

The initial maintenance branch starts at upstream v1.8.1, commit
`b22a72a024a29699b559ea8df2deb32c7bcb4ccf`.

The working patch flushes buffered tunnel writes when a reader goes
idle. Remove it from the maintenance stack once an upstream release
contains an equivalent fix and passes the regression checks.
