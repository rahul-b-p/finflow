import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it } from 'vitest';
import { App } from './App';

afterEach(cleanup);

it('renders the FinFlow landing page', () => {
  render(<MemoryRouter><App /></MemoryRouter>);

  expect(screen.getByRole('heading', { name: 'FinFlow' })).toBeTruthy();
});

it('offers a way home from an unknown route', () => {
  render(<MemoryRouter initialEntries={['/missing']}><App /></MemoryRouter>);

  expect(screen.getByRole('heading', { name: 'Page not found' })).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Back to FinFlow' }).getAttribute('href')).toBe('/');
});
