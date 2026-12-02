# Agentgateway fork

This fork carries focused AKE Gateway fixes against reviewed upstream
agentgateway releases. The `dev` branch is the maintained branch.
`upstream/main` mirrors the upstream default branch without local commits.

GitHub Actions are disabled in this fork through the owning Terraform
configuration. Upstream workflow files stay in place and are inert. Keeping
them avoids conflicts when a new upstream release changes those files.
The fork automation runs in the private build repository.

The AKE maintainers validate candidate rebases and build private ARM64
images from an exact reviewed fork commit with trusted Analogsea CI.
Before changing the deployed image, verify the candidate in an isolated
Gateway and keep the existing digest available for rollback.
