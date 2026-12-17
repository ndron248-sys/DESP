DESP cloud APK build (GitHub Actions)

IMPORTANT: This project still requires a deployed DESP server with a real HTTPS URL.
Do not use https://desp.example; it is only a placeholder.

The GitHub workflow is at .github/workflows/android-apk.yml.

For the first cloud build using the ZIP upload approach:
1. Create a private GitHub repository.
2. Upload this ZIP file to the repository root without extracting it.
3. In the repository, create .github/workflows/android-apk.yml and paste the workflow content from the included file.
4. Open Actions -> Build DESP Android APK -> Run workflow.
5. Enter the real HTTPS URL of the deployed DESP server.
6. Download the DESP-Android-debug-APK artifact from the completed workflow run.

The workflow produces a debug APK for testing. It is not a Play Store release build.
