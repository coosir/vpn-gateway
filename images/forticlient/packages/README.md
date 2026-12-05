# FortiClient package, kept locally

`make fetch-forticlient` downloads Fortinet's `.deb` here, as
`forticlient_<version>_amd64.deb`, and checks it against the SHA-256 pinned in
`images/forticlient/Dockerfile`. The image build then uses this copy instead
of downloading it from Fortinet. Without a copy here, the build downloads it,
once per builder cache.

The package is git-ignored: Fortinet's licence does not allow passing it on.
