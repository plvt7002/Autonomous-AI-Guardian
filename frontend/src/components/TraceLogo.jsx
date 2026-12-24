import React from "react";

export default function TraceLogo({ className = "h-5 w-5" }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <rect x="2" y="2" width="20" height="20" rx="5" fill="#161920" stroke="rgba(255,255,255,0.12)" strokeWidth="1.2" />
      <path d="M6.5 15.5L10.5 11.5L13.5 13.5L17.5 8.5" stroke="#6366F1" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="6.5" cy="15.5" r="1.4" fill="#E6E8EC" />
      <circle cx="10.5" cy="11.5" r="1.4" fill="#E6E8EC" />
      <circle cx="13.5" cy="13.5" r="1.4" fill="#E6E8EC" />
      <circle cx="17.5" cy="8.5" r="1.6" fill="#6366F1" />
    </svg>
  );
}
