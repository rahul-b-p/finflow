import { Link, Route, Routes } from 'react-router-dom';

export function App() {
  return (
    <main>
      <Routes>
        <Route path="/" element={<h1>FinFlow</h1>} />
        <Route
          path="*"
          element={(
            <>
              <h1>Page not found</h1>
              <Link to="/">Back to FinFlow</Link>
            </>
          )}
        />
      </Routes>
    </main>
  );
}
