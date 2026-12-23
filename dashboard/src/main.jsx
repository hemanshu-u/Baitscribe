import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./styles.css";

class DashboardErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, errorMessage: "" };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      errorMessage: (error && error.message) || "Unexpected dashboard render error.",
    };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="app-shell" data-theme="dark">
          <div className="page-container">
            <div className="panel" role="alert">
              <div className="banner banner-offline">
                <span>
                  <strong>Dashboard Render Error:</strong> {this.state.errorMessage}
                </span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => window.location.reload()}
                >
                  Reload Console
                </button>
              </div>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <DashboardErrorBoundary>
      <App />
    </DashboardErrorBoundary>
  </React.StrictMode>
);
