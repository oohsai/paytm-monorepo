"use client";

import { Button } from "./button";

interface AppbarProps {
  signedIn: boolean;
  onSignin: () => void;
  onSignout: () => void;
}

export const Appbar = ({ signedIn, onSignin, onSignout }: AppbarProps) => {
  return (
    <div className="flex justify-between border-b px-4">
      <div className="text-lg flex flex-col justify-center">PayTM</div>
      <div className="flex flex-col justify-center pt-2">
        <Button onClick={signedIn ? onSignout : onSignin}>
          {signedIn ? "Logout" : "Login"}
        </Button>
      </div>
    </div>
  );
};
