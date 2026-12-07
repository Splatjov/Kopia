import { useRef, useState } from "react";
import { Redirect, router } from "expo-router";
import * as Haptics from "expo-haptics";
import { Linking, StyleSheet, Text, TextInput, View } from "react-native";
import { useSession } from "@/auth/use-session";
import { DrawnButton } from "@/components/drawn-button";
import { LoadingState } from "@/components/feedback";
import { PaperScreen } from "@/components/paper-screen";
import { Highlighter, SketchField } from "@/components/sketch-components";
import { colors, fonts, spacing } from "@/theme/tokens";

export default function LoginRoute() {
  const { isAuthenticated, isBootstrapping, isGuest, signIn, continueAsGuest } = useSession();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState<"sign-in" | "guest" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const passwordInput = useRef<TextInput>(null);
  const submitting = useRef(false);

  if (isBootstrapping) {
    return (
      <PaperScreen>
        <LoadingState label="Opening KOPIA…" />
      </PaperScreen>
    );
  }
  if (isAuthenticated) return <Redirect href="/" />;

  const run = async (action: "sign-in" | "guest", work: () => Promise<void>) => {
    submitting.current = true;
    setBusy(action);
    setError(null);
    try {
      await work();
    } catch (cause) {
      setError(
        action === "guest"
          ? "Couldn't continue. Try again."
          : cause instanceof Error
            ? cause.message
            : "Couldn't sign in. Try again.",
      );
      if (process.env.EXPO_OS === "ios" && action === "sign-in") {
        void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Error).catch(() => undefined);
      }
    } finally {
      submitting.current = false;
      setBusy(null);
    }
  };

  const submit = () => {
    if (submitting.current) return;
    if (!username.trim() || !password) {
      setError("Enter your CampusNet username and password.");
      return;
    }
    void run("sign-in", async () => {
      await signIn(username.trim(), password);
      if (process.env.EXPO_OS === "ios") {
        void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success).catch(() => undefined);
      }
    });
  };

  const enterAsGuest = () => {
    if (submitting.current) return;
    void run("guest", async () => {
      if (!isGuest) await continueAsGuest();
      router.replace("/home");
    });
  };

  return (
    <PaperScreen contentContainerStyle={styles.screen}>
      <View accessible accessibilityRole="header" accessibilityLabel="KOPIA">
        <Highlighter seed={61} style={styles.marker}>
          <Text style={styles.title}>KOPIA.</Text>
        </Highlighter>
      </View>
      <View style={styles.form}>
        <SketchField
          accented
          accessibilityLabel="CampusNet username"
          autoCapitalize="none"
          autoComplete="username"
          autoCorrect={false}
          editable={!busy}
          label="CampusNet username"
          onChangeText={setUsername}
          onSubmitEditing={() => passwordInput.current?.focus()}
          returnKeyType="next"
          submitBehavior="submit"
          value={username}
        />
        <SketchField
          accessibilityLabel="CampusNet password"
          autoCapitalize="none"
          autoComplete="current-password"
          editable={!busy}
          inputRef={passwordInput}
          label="Password"
          onChangeText={setPassword}
          onSubmitEditing={submit}
          returnKeyType="go"
          secureTextEntry
          value={password}
        />
        {error ? (
          <Text accessibilityRole="alert" accessibilityLiveRegion="polite" style={styles.error}>
            {error}
          </Text>
        ) : null}
      </View>
      <View style={styles.actions}>
        <DrawnButton label="Sign in" busy={busy === "sign-in"} disabled={!!busy} onPress={submit} />
        <DrawnButton
          label={isGuest ? "Back to KOPIA" : "Continue as guest"}
          variant="quiet"
          busy={busy === "guest"}
          disabled={!!busy}
          onPress={enterAsGuest}
        />
      </View>
      <Text style={styles.notice}>
        KOPIA is unofficial and not run by Constructor University or SECANDA. Your CampusNet password goes to the KOPIA
        server, which signs in to CampusNet for you, and is stored there encrypted for up to 180 days so you stay signed
        in.{" "}
        <Text
          accessibilityRole="link"
          onPress={() => void Linking.openURL("https://kopia.ink/privacy")}
          style={styles.noticeLink}
        >
          Privacy policy
        </Text>
      </Text>
    </PaperScreen>
  );
}

const styles = StyleSheet.create({
  // A stable top inset keeps the form in place as web fonts load.
  screen: { paddingHorizontal: spacing.screenGutter + 8, paddingTop: 68, paddingBottom: 40, gap: 28 },
  marker: { marginLeft: -8 },
  title: { color: colors.ink, fontFamily: fonts.semibold, fontSize: 44, letterSpacing: -1.5, lineHeight: 50 },
  form: { gap: 16 },
  actions: { gap: 4 },
  error: { color: colors.error, fontFamily: fonts.regular, fontSize: 13, lineHeight: 18 },
  notice: { color: colors.muted, fontFamily: fonts.regular, fontSize: 12.5, lineHeight: 18 },
  noticeLink: { color: colors.blue, textDecorationLine: "underline" },
});
