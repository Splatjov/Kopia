import { useState } from "react";
import { Redirect, router } from "expo-router";
import { Pressable, Text, View } from "react-native";
import { SketchFrame } from "@/components/drawably-native";
import { DrawnButton } from "@/components/drawn-button";
import { PaperScreen } from "@/components/paper-screen";
import { Highlighter, SketchField } from "@/components/sketch-components";
import { useSecanda } from "@/secanda/use-secanda";
import { colors, fonts } from "@/theme/tokens";

export default function LinkWalletRoute() {
  const secanda = useSecanda();
  const [email, setEmail] = useState("");

  if (secanda.session) return <Redirect href="/" />;

  return (
    <PaperScreen contentContainerStyle={{ paddingHorizontal: 30, paddingTop: 76, paddingBottom: 46 }}>
      <View
        accessibilityLabel="KOPIA"
        style={{ width: 56, height: 56, marginBottom: 26, alignItems: "center", justifyContent: "center" }}
      >
        <SketchFrame fill={colors.marker} seed={29} shape="circle" strokeWidth={1.5} treatment="scribble" />
        <Text selectable style={{ color: colors.ink, fontFamily: fonts.semibold, fontSize: 22 }}>
          k
        </Text>
      </View>
      <Text
        selectable
        style={{ color: colors.ink, fontFamily: fonts.semibold, fontSize: 36, letterSpacing: -1.3, lineHeight: 39 }}
      >
        Link your
      </Text>
      <Highlighter seed={67} style={{ marginLeft: -8 }}>
        <Text
          selectable
          style={{ color: colors.ink, fontFamily: fonts.semibold, fontSize: 36, letterSpacing: -1.3, lineHeight: 39 }}
        >
          campus card.
        </Text>
      </Highlighter>
      <Text
        selectable
        style={{ color: colors.muted, fontFamily: fonts.regular, fontSize: 13.5, lineHeight: 20, marginTop: 14 }}
      >
        KOPIA needs your SECANDA account for the printer balance, transactions and Scan & pay. Dining funds are
        separate.
      </Text>
      <Text
        selectable
        style={{ color: colors.muted, fontFamily: fonts.regular, fontSize: 13.5, lineHeight: 20, marginTop: 10 }}
      >
        Linking lets the KOPIA server act on your SECANDA wallet: show your balance and history, pay at terminals you
        scan and carry out balance shares you create. Unlink at any time to revoke KOPIA's access.
      </Text>

      <View style={{ marginTop: 30 }}>
        <SketchField
          accented
          accessibilityLabel="SECANDA email"
          autoCapitalize="none"
          autoComplete="email"
          autoCorrect={false}
          editable={!secanda.isBusy}
          keyboardType="email-address"
          label="SECANDA email"
          onChangeText={setEmail}
          onSubmitEditing={() => void secanda.link(email).catch(() => undefined)}
          placeholder="student@constructor.university"
          returnKeyType="go"
          value={email}
        />
      </View>

      {secanda.error ? (
        <Text
          selectable
          style={{ color: colors.error, fontFamily: fonts.regular, fontSize: 13, lineHeight: 18, marginTop: 18 }}
        >
          {secanda.error}
        </Text>
      ) : null}

      <DrawnButton
        label="Link wallet"
        busy={secanda.isBusy || secanda.isRestoring}
        onPress={() => void secanda.link(email).catch(() => undefined)}
        style={{ marginTop: 34 }}
      />
      <Pressable
        accessibilityRole="button"
        disabled={secanda.isBusy}
        onPress={() => router.replace("/home")}
        style={{ marginTop: 22, alignSelf: "center", minHeight: 44, justifyContent: "center" }}
      >
        <Text style={{ color: colors.muted, fontFamily: fonts.medium, fontSize: 14 }}>Do this later</Text>
      </Pressable>
    </PaperScreen>
  );
}
