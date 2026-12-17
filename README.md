# pyfim

A small file integrity monitor in the spirit of Tripwire and AIDE. It records
a SHA-256 baseline of a directory, then reports files that were added,
removed, modified or had their permissions changed.
