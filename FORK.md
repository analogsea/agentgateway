# Agentgateway fork

This fork carries focused AKE Gateway fixes against reviewed upstream
agentgateway releases. The `dev` branch is the maintained branch.
`upstream/main` mirrors the upstream default branch without local commits.

The AKE maintainers validate candidate rebases and build private ARM64
images from an exact reviewed fork commit with trusted Analogsea CI.
Before changing the deployed image, verify the candidate in an isolated
Gateway and keep the existing digest available for rollback.
